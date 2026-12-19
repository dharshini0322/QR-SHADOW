import { useCallback, useEffect, useRef, useState } from 'react';
import jsQR from 'jsqr';
import QRCode from 'qrcode';
import {
  AlertTriangle,
  Camera,
  CameraOff,
  CheckCircle2,
  Copy,
  Download,
  FlaskConical,
  ImagePlus,
  Search,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { SAMPLE_TEST_CASES, defangUrl } from '../shared/threatEngine';
import type { Language, ScanRecord, ScanSource } from '../shared/types';
import type { Translations } from '../lib/i18n';
import { api } from '../lib/api';

type ScannerTab = 'upload' | 'camera' | 'manual' | 'samples';

const ALLOWED_EXTENSIONS = ['.png', '.jpg', '.jpeg', '.webp'];
const ALLOWED_MIME = new Set(['image/png', 'image/jpeg', 'image/webp']);
const MAX_FILE_BYTES = 10 * 1024 * 1024;

interface ScannerPageProps {
  language: Language;
  t: Translations;
  enableAnimations: boolean;
  onScanComplete: (record: ScanRecord, autoOpen: boolean) => void;
  onNotify: (type: 'success' | 'error' | 'info', text: string) => void;
}

function validateImageSignature(buffer: ArrayBuffer): boolean {
  const bytes = new Uint8Array(buffer.slice(0, 12));
  if (bytes.length < 12) return false;
  // PNG: 89 50 4E 47
  const isPng = bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47;
  // JPEG: FF D8 FF
  const isJpeg = bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
  // WEBP: RIFF....WEBP
  const isWebp =
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50;
  return isPng || isJpeg || isWebp;
}

async function decodeImageFile(file: File): Promise<string> {
  const ext = file.name.slice(file.name.lastIndexOf('.')).toLowerCase();
  if (!ALLOWED_EXTENSIONS.includes(ext) || !ALLOWED_MIME.has(file.type) || file.size > MAX_FILE_BYTES) {
    throw new Error('INVALID_FILE');
  }

  const buffer = await file.arrayBuffer();
  if (!validateImageSignature(buffer)) {
    throw new Error('INVALID_FILE');
  }

  const objectUrl = URL.createObjectURL(file);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error('DECODE_ERROR'));
      el.src = objectUrl;
    });

    const maxDim = 1400;
    const scale = Math.min(1, maxDim / Math.max(img.naturalWidth || 1, img.naturalHeight || 1));
    const width = Math.max(1, Math.round((img.naturalWidth || 1) * scale));
    const height = Math.max(1, Math.round((img.naturalHeight || 1) * scale));

    const canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext('2d');
    if (!ctx) throw new Error('DECODE_ERROR');

    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, width, height);
    ctx.drawImage(img, 0, 0, width, height);

    const imageData = ctx.getImageData(0, 0, width, height);
    const decoded = jsQR(imageData.data, imageData.width, imageData.height, {
      inversionAttempts: 'attemptBoth',
    });

    if (!decoded || !decoded.data.trim()) {
      throw new Error('DECODE_ERROR');
    }
    return decoded.data.trim();
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}

export function ScannerPage({
  language,
  t,
  enableAnimations,
  onScanComplete,
  onNotify,
}: ScannerPageProps) {
  const [activeTab, setActiveTab] = useState<ScannerTab>('upload');
  const [dragActive, setDragActive] = useState(false);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [extractedPayload, setExtractedPayload] = useState<string | null>(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [lastRecord, setLastRecord] = useState<ScanRecord | null>(null);
  const [manualInput, setManualInput] = useState('');

  // Camera state
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const rafRef = useRef<number>(0);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [cameraActive, setCameraActive] = useState(false);

  // Sample QR data URLs
  const [sampleQrs, setSampleQrs] = useState<Record<string, string>>({});

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const stopCamera = useCallback(() => {
    if (rafRef.current) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = 0;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((track) => track.stop());
      streamRef.current = null;
    }
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
    setCameraActive(false);
  }, []);

  useEffect(() => {
    return () => {
      stopCamera();
      if (previewUrl) URL.revokeObjectURL(previewUrl);
    };
  }, [stopCamera, previewUrl]);

  // Generate real scannable sample QR images when Testing Lab tab is opened
  useEffect(() => {
    if (activeTab !== 'samples') return;
    let cancelled = false;

    const buildSamples = async () => {
      const map: Record<string, string> = {};
      for (const tc of SAMPLE_TEST_CASES) {
        if (tc.isInvalidImage) {
          const canvas = document.createElement('canvas');
          canvas.width = 220;
          canvas.height = 220;
          const ctx = canvas.getContext('2d');
          if (ctx) {
            ctx.fillStyle = '#0f172a';
            ctx.fillRect(0, 0, 220, 220);
            ctx.fillStyle = '#475569';
            for (let i = 0; i < 65; i += 1) {
              ctx.fillRect((i * 37) % 200, (i * 53) % 200, 12, 12);
            }
            map[tc.id] = canvas.toDataURL('image/png');
          }
        } else {
          try {
            map[tc.id] = await QRCode.toDataURL(tc.payload, {
              width: 220,
              margin: 2,
              color: { dark: '#080910', light: '#f8fafc' },
            });
          } catch {
            // Skip failed generation
          }
        }
      }
      if (!cancelled) setSampleQrs(map);
    };

    void buildSamples();
    return () => {
      cancelled = true;
    };
  }, [activeTab]);

  const runAnalysis = useCallback(
    async (payload: string, source: ScanSource, isSimulated = false) => {
      setErrorMsg(null);
      setExtractedPayload(payload);
      setAnalyzing(true);
      try {
        const record = await api.analyzePayload(payload, source, isSimulated);
        setLastRecord(record);
        onScanComplete(record, false);
        onNotify(
          record.riskLevel === 'HIGH RISK' ? 'error' : record.riskLevel === 'SUSPICIOUS' ? 'info' : 'success',
          `${record.riskLevel} (${record.riskScore}/100) — ${record.id}`,
        );
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Analysis failed.';
        setErrorMsg(message);
        onNotify('error', message);
      } finally {
        setAnalyzing(false);
      }
    },
    [onScanComplete, onNotify],
  );

  const handleFile = async (file: File) => {
    setErrorMsg(null);
    setLastRecord(null);
    setExtractedPayload(null);

    if (previewUrl) URL.revokeObjectURL(previewUrl);
    const localPreview = URL.createObjectURL(file);
    setPreviewUrl(localPreview);

    try {
      const payload = await decodeImageFile(file);
      await runAnalysis(payload, 'upload', false);
    } catch (err) {
      const code = err instanceof Error ? err.message : '';
      const msg = code === 'INVALID_FILE' ? t.scanner.invalidFile : t.scanner.decodeError;
      setErrorMsg(msg);
      onNotify('error', msg);
    }
  };

  const handleStartCamera = async () => {
    setErrorMsg(null);
    setLastRecord(null);
    setExtractedPayload(null);

    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      setErrorMsg(t.scanner.cameraError);
      return;
    }

    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: 'environment' }, width: { ideal: 1280 }, height: { ideal: 720 } },
        audio: false,
      });
      streamRef.current = stream;
      setCameraActive(true);

      const video = videoRef.current;
      if (video) {
        video.srcObject = stream;
        await video.play();
      }

      const scanFrame = () => {
        const currentVideo = videoRef.current;
        const canvas = canvasRef.current;
        if (!currentVideo || !canvas || !streamRef.current) return;

        if (currentVideo.readyState === currentVideo.HAVE_ENOUGH_DATA) {
          canvas.width = currentVideo.videoWidth;
          canvas.height = currentVideo.videoHeight;
          const ctx = canvas.getContext('2d');
          if (ctx) {
            ctx.drawImage(currentVideo, 0, 0, canvas.width, canvas.height);
            const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
            const decoded = jsQR(imgData.data, imgData.width, imgData.height, {
              inversionAttempts: 'attemptBoth',
            });
            if (decoded && decoded.data.trim()) {
              stopCamera();
              void runAnalysis(decoded.data.trim(), 'camera', false);
              return;
            }
          }
        }
        rafRef.current = requestAnimationFrame(scanFrame);
      };

      rafRef.current = requestAnimationFrame(scanFrame);
    } catch {
      stopCamera();
      setErrorMsg(t.scanner.cameraError);
      onNotify('error', t.scanner.cameraError);
    }
  };

  const handleCopy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      onNotify('success', t.common.copied);
    } catch {
      onNotify('error', 'Clipboard access unavailable.');
    }
  };

  const handleRunSample = async (id: string, payload: string, isInvalid?: boolean) => {
    setErrorMsg(null);
    setLastRecord(null);
    setExtractedPayload(null);

    if (isInvalid) {
      setErrorMsg(t.scanner.decodeError);
      onNotify('info', t.scanner.decodeError);
      return;
    }

    // Re-decode the generated PNG QR data URL cleanly to prove end-to-end decoding
    const dataUrl = sampleQrs[id];
    if (dataUrl) {
      try {
        const res = await fetch(dataUrl);
        const blob = await res.blob();
        const file = new File([blob], `${id}.png`, { type: 'image/png' });
        const decoded = await decodeImageFile(file);
        await runAnalysis(decoded, 'sample', true);
        return;
      } catch {
        // Fallback to direct payload for simulated case
      }
    }
    await runAnalysis(payload, 'sample', true);
  };

  const switchTab = (tab: ScannerTab) => {
    if (tab !== 'camera' && cameraActive) stopCamera();
    setActiveTab(tab);
    setErrorMsg(null);
  };

  return (
    <div className="space-y-6 animate-page-enter">
      <div>
        <h1 className="font-display text-2xl sm:text-3xl font-bold text-white">{t.scanner.title}</h1>
        <p className="mt-1.5 text-sm text-slate-400">{t.scanner.subtitle}</p>
      </div>

      {/* Mode Switcher Tabs */}
      <div className="flex flex-wrap items-center gap-1.5 rounded-xl border border-slate-800 bg-[#0b0d17] p-1.5 w-fit">
        {(
          [
            { id: 'upload', label: t.scanner.tabUpload, icon: Upload },
            { id: 'camera', label: t.scanner.tabCamera, icon: Camera },
            { id: 'manual', label: t.scanner.tabManual, icon: Search },
            { id: 'samples', label: t.scanner.tabSamples, icon: FlaskConical },
          ] as const
        ).map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => switchTab(tab.id)}
              className={`inline-flex min-h-[40px] items-center gap-2 rounded-lg px-4 py-2 text-xs sm:text-sm font-medium transition-colors whitespace-nowrap ${
                active
                  ? 'bg-purple-600 text-white'
                  : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-100'
              }`}
            >
              <Icon className="h-4 w-4 shrink-0" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* Scanner Panels */}
      {activeTab === 'upload' && (
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragActive(true);
          }}
          onDragLeave={() => setDragActive(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragActive(false);
            const dropped = e.dataTransfer.files?.[0];
            if (dropped) void handleFile(dropped);
          }}
          className={`glass-panel rounded-2xl border-2 border-dashed p-8 sm:p-12 text-center transition-colors ${
            dragActive ? 'border-purple-400 bg-purple-500/10' : 'border-slate-700/80 hover:border-purple-500/45'
          }`}
        >
          <input
            ref={fileInputRef}
            type="file"
            accept=".png,.jpg,.jpeg,.webp,image/png,image/jpeg,image/webp"
            className="hidden"
            onChange={(e) => {
              const selected = e.target.files?.[0];
              if (selected) void handleFile(selected);
              e.target.value = '';
            }}
          />

          {previewUrl ? (
            <div className="mx-auto mb-5 relative h-44 w-44 overflow-hidden rounded-xl border border-purple-500/40 bg-white p-2">
              <img src={previewUrl} alt="Uploaded QR preview" className="h-full w-full object-contain" />
              {analyzing && enableAnimations && (
                <div className="pointer-events-none absolute inset-x-0 top-0 h-0.5 bg-emerald-400 shadow-[0_0_12px_#22c55e] animate-scan-sweep" />
              )}
            </div>
          ) : (
            <div className="mx-auto mb-5 flex h-16 w-16 items-center justify-center rounded-2xl border border-purple-500/30 bg-purple-500/10 text-purple-300">
              <ImagePlus className="h-8 w-8" />
            </div>
          )}

          <p className="text-base font-medium text-slate-100">{t.scanner.uploadDrop}</p>
          <p className="mt-2 text-xs text-slate-400">{t.scanner.uploadHint}</p>

          <div className="mt-6 flex justify-center">
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex min-h-[42px] items-center gap-2 rounded-lg bg-purple-600 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-purple-500 whitespace-nowrap"
            >
              <Upload className="h-4 w-4" />
              <span>{t.scanner.selectFile}</span>
            </button>
          </div>
        </div>
      )}

      {activeTab === 'camera' && (
        <div className="glass-panel rounded-2xl p-6 sm:p-8">
          <div className="mx-auto max-w-xl">
            <div className="relative aspect-video overflow-hidden rounded-xl border border-purple-500/35 bg-[#06070d]">
              <video
                ref={videoRef}
                muted
                playsInline
                className={`h-full w-full object-cover ${cameraActive ? 'opacity-100' : 'opacity-20'}`}
              />
              <canvas ref={canvasRef} className="hidden" />

              {/* Scanning Reticle */}
              <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
                <div className="relative h-52 w-52 sm:h-56 sm:w-56">
                  <span className="absolute left-0 top-0 h-8 w-8 border-l-2 border-t-2 border-purple-400" />
                  <span className="absolute right-0 top-0 h-8 w-8 border-r-2 border-t-2 border-purple-400" />
                  <span className="absolute bottom-0 left-0 h-8 w-8 border-b-2 border-l-2 border-emerald-400" />
                  <span className="absolute bottom-0 right-0 h-8 w-8 border-b-2 border-r-2 border-emerald-400" />
                  {cameraActive && enableAnimations && (
                    <span className="absolute inset-x-1 top-0 h-0.5 bg-emerald-400 shadow-[0_0_12px_#22c55e] animate-scan-sweep" />
                  )}
                </div>
              </div>
            </div>

            <p className="mt-4 text-center text-xs text-slate-400">{t.scanner.cameraPrompt}</p>

            <div className="mt-5 flex justify-center gap-3">
              {!cameraActive ? (
                <button
                  type="button"
                  onClick={() => void handleStartCamera()}
                  className="inline-flex min-h-[42px] items-center gap-2 rounded-lg bg-purple-600 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-purple-500 whitespace-nowrap"
                >
                  <Camera className="h-4 w-4" />
                  <span>{t.scanner.startCamera}</span>
                </button>
              ) : (
                <button
                  type="button"
                  onClick={stopCamera}
                  className="inline-flex min-h-[42px] items-center gap-2 rounded-lg bg-red-600 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-red-500 whitespace-nowrap"
                >
                  <CameraOff className="h-4 w-4" />
                  <span>{t.scanner.stopCamera}</span>
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {activeTab === 'manual' && (
        <div className="glass-panel rounded-2xl p-6 sm:p-8">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (!manualInput.trim()) return;
              void runAnalysis(manualInput.trim(), 'manual', false);
            }}
            className="space-y-4 max-w-3xl"
          >
            <label htmlFor="manual-qr-input" className="block text-sm font-medium text-slate-200">
              {t.scanner.manualLabel}
            </label>
            <textarea
              id="manual-qr-input"
              rows={3}
              value={manualInput}
              onChange={(e) => setManualInput(e.target.value)}
              placeholder={t.scanner.manualPlaceholder}
              className="w-full rounded-xl border border-slate-700 bg-[#080910] px-4 py-3 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-purple-500 focus:outline-none focus:ring-2 focus:ring-purple-500/30"
            />
            <div className="flex flex-wrap items-center justify-between gap-3">
              <span className="text-xs text-slate-400">{t.scanner.neverAutoOpen}</span>
              <button
                type="submit"
                disabled={!manualInput.trim() || analyzing}
                className="inline-flex min-h-[42px] items-center gap-2 rounded-lg bg-purple-600 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-purple-500 disabled:opacity-50 whitespace-nowrap"
              >
                <ShieldCheck className="h-4 w-4" />
                <span>{t.scanner.analyzePayload}</span>
              </button>
            </div>
          </form>
        </div>
      )}

      {activeTab === 'samples' && (
        <div className="space-y-5">
          <div className="rounded-xl border border-orange-500/30 bg-orange-500/10 px-4 py-3 text-xs leading-relaxed text-orange-200 flex items-start gap-3">
            <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5 text-orange-400" />
            <span>{t.scanner.sampleWarning}</span>
          </div>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
            {SAMPLE_TEST_CASES.map((tc) => {
              const riskText =
                tc.expectedRisk === 'HIGH RISK'
                  ? 'text-red-400'
                  : tc.expectedRisk === 'SUSPICIOUS'
                    ? 'text-orange-400'
                    : tc.expectedRisk === 'INVALID'
                      ? 'text-slate-400'
                      : 'text-emerald-400';
              return (
                <div key={tc.id} className="glass-panel rounded-xl p-5 flex flex-col justify-between gap-4">
                  <div className="flex items-start gap-4">
                    <div className="h-20 w-20 shrink-0 overflow-hidden rounded-lg border border-slate-700 bg-white p-1 flex items-center justify-center">
                      {sampleQrs[tc.id] ? (
                        <img
                          src={sampleQrs[tc.id]}
                          alt={tc.titleEn}
                          className="h-full w-full object-contain"
                        />
                      ) : (
                        <div className="h-6 w-6 animate-spin rounded-full border-2 border-purple-500 border-t-transparent" />
                      )}
                    </div>
                    <div className="min-w-0 flex-1">
                      <p className={`text-xs font-semibold ${riskText}`}>{tc.expectedRisk}</p>
                      <h3 className="mt-1 text-sm font-semibold text-slate-100">
                        {language === 'ta' ? tc.titleTa : tc.titleEn}
                      </h3>
                      <p className="mt-1 text-xs leading-relaxed text-slate-400">
                        {language === 'ta' ? tc.descriptionTa : tc.descriptionEn}
                      </p>
                    </div>
                  </div>

                  <div className="flex items-center justify-between gap-2 border-t border-slate-800/80 pt-3">
                    <button
                      type="button"
                      onClick={() => void handleRunSample(tc.id, tc.payload, tc.isInvalidImage)}
                      className="rounded-lg bg-purple-600 px-3.5 py-2 text-xs font-semibold text-white transition-colors hover:bg-purple-500 whitespace-nowrap"
                    >
                      {t.scanner.runSample}
                    </button>
                    {sampleQrs[tc.id] && (
                      <a
                        href={sampleQrs[tc.id]}
                        download={`qr-shadow-sample-${tc.id}.png`}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-300 hover:bg-slate-800 whitespace-nowrap"
                      >
                        <Download className="h-3.5 w-3.5" />
                        <span>{t.scanner.downloadSampleQr}</span>
                      </a>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Analyzing Progress State */}
      {analyzing && (
        <div className="glass-panel-glow rounded-xl p-6">
          <p className="font-display text-sm font-semibold text-purple-300">{t.scanner.analyzingTitle}</p>
          <p className="mt-1 text-xs text-slate-400">{t.scanner.analyzingSubtitle}</p>
          <div className="relative mt-4 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
            <div className="absolute inset-y-0 w-1/2 rounded-full bg-gradient-to-r from-purple-500 via-emerald-400 to-purple-500 animate-progress-shimmer" />
          </div>
        </div>
      )}

      {/* Error State */}
      {errorMsg && !analyzing && (
        <div className="flex items-start gap-3 rounded-xl border border-red-500/35 bg-red-500/10 px-4 py-3.5 text-sm text-red-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-red-400" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Safe Extracted Result Preview */}
      {extractedPayload && !analyzing && (
        <div className="glass-panel-glow rounded-2xl p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <CheckCircle2 className="h-5 w-5 text-emerald-400" />
              <h2 className="text-base font-semibold text-slate-100">{t.scanner.extractedTitle}</h2>
            </div>
            {lastRecord && (
              <span
                className={`font-mono text-sm font-bold tabular-nums ${
                  lastRecord.riskLevel === 'HIGH RISK'
                    ? 'text-red-400'
                    : lastRecord.riskLevel === 'SUSPICIOUS'
                      ? 'text-orange-400'
                      : 'text-emerald-400'
                }`}
              >
                {lastRecord.riskScore}/100 · {t.common.riskLabels[lastRecord.riskLevel]}
              </span>
            )}
          </div>

          {/* Read-only defanged & raw view — never rendered as clickable href */}
          <div className="rounded-lg border border-slate-800 bg-[#080910] p-4 font-mono text-xs sm:text-sm text-slate-200 break-all select-all">
            {defangUrl(extractedPayload)}
          </div>

          <p className="text-xs text-slate-400">{t.scanner.neverAutoOpen}</p>

          <div className="flex flex-wrap items-center gap-3 pt-1">
            {lastRecord && (
              <button
                type="button"
                onClick={() => onScanComplete(lastRecord, true)}
                className="inline-flex min-h-[40px] items-center gap-2 rounded-lg bg-purple-600 px-4 py-2 text-xs sm:text-sm font-semibold text-white transition-colors hover:bg-purple-500 whitespace-nowrap"
              >
                <ShieldAlert className="h-4 w-4" />
                <span>{t.scanner.openAnalysis}</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => void handleCopy(defangUrl(extractedPayload))}
              className="inline-flex min-h-[40px] items-center gap-2 rounded-lg border border-slate-700 px-4 py-2 text-xs sm:text-sm font-medium text-slate-200 transition-colors hover:bg-slate-800 whitespace-nowrap"
            >
              <Copy className="h-4 w-4" />
              <span>{t.scanner.copyDefanged}</span>
            </button>
            <button
              type="button"
              onClick={() => void handleCopy(extractedPayload)}
              className="inline-flex min-h-[40px] items-center gap-2 rounded-lg border border-slate-700 px-4 py-2 text-xs sm:text-sm font-medium text-slate-300 transition-colors hover:bg-slate-800 whitespace-nowrap"
            >
              <Copy className="h-4 w-4" />
              <span>{t.scanner.copyRaw}</span>
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
