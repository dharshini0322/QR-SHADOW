import { useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  Copy,
  Download,
  FileText,
  Globe,
  Info,
  QrCode,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import type { Language, PageId, ScanRecord } from '../shared/types';
import type { Translations } from '../lib/i18n';
import { defangUrl } from '../shared/threatEngine';
import { RiskMeter } from '../components/RiskMeter';
import { api } from '../lib/api';
import { buildTextReport, downloadPdfReport, downloadTextFile } from '../lib/reportGenerator';

interface AnalysisPageProps {
  scan: ScanRecord | null;
  language: Language;
  t: Translations;
  onNavigate: (page: PageId) => void;
  onScanUpdated: (updated: ScanRecord) => void;
  onNotify: (type: 'success' | 'error' | 'info', text: string) => void;
}

export function AnalysisPage({
  scan,
  language,
  t,
  onNavigate,
  onScanUpdated,
  onNotify,
}: AnalysisPageProps) {
  const [aiLoading, setAiLoading] = useState(false);

  if (!scan) {
    return (
      <div className="glass-panel rounded-2xl p-12 text-center animate-page-enter">
        <div className="mx-auto flex h-16 w-16 items-center justify-center rounded-2xl border border-purple-500/30 bg-purple-500/10 text-purple-300">
          <QrCode className="h-8 w-8" />
        </div>
        <h1 className="font-display mt-5 text-2xl font-bold text-white">{t.analysis.emptyTitle}</h1>
        <p className="mx-auto mt-2 max-w-md text-sm text-slate-400">{t.analysis.emptySubtitle}</p>
        <div className="mt-6 flex justify-center gap-3">
          <button
            type="button"
            onClick={() => onNavigate('scanner')}
            className="rounded-lg bg-purple-600 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-purple-500"
          >
            {t.analysis.goToScanner}
          </button>
          <button
            type="button"
            onClick={() => onNavigate('history')}
            className="rounded-lg border border-slate-700 px-5 py-2.5 text-sm font-medium text-slate-200 transition-colors hover:bg-slate-800"
          >
            {t.analysis.backToHistory}
          </button>
        </div>
      </div>
    );
  }

  const handleCopy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      onNotify('success', t.common.copied);
    } catch {
      onNotify('error', 'Clipboard access unavailable.');
    }
  };

  const handleGenerateAi = async () => {
    setAiLoading(true);
    try {
      const updated = await api.generateAiSummary(scan.id);
      onScanUpdated(updated);
      onNotify('success', t.analysis.aiSummaryTitle + ' ready.');
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Unable to generate AI summary.');
    } finally {
      setAiLoading(false);
    }
  };

  const localFindings = scan.findings.filter((f) => f.category === 'local_heuristic');
  const externalFindings = scan.findings.filter((f) => f.category === 'external_intel');

  const severityColor = (severity: string) => {
    switch (severity) {
      case 'critical':
        return 'text-red-400';
      case 'high':
        return 'text-orange-400';
      case 'medium':
        return 'text-amber-300';
      case 'low':
        return 'text-purple-300';
      default:
        return 'text-sky-300';
    }
  };

  const aiSummaryText =
    language === 'ta' ? scan.aiSummaryTa || scan.aiSummaryEn : scan.aiSummaryEn;

  return (
    <div className="space-y-6 animate-page-enter">
      {/* Header row */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <button
            type="button"
            onClick={() => onNavigate('history')}
            className="mb-2 inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 transition-colors hover:text-purple-300"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            <span>{t.analysis.backToHistory}</span>
          </button>
          <h1 className="font-display text-2xl sm:text-3xl font-bold text-white">
            {t.analysis.shadowTrace}
          </h1>
          <p className="mt-1 text-xs text-slate-400 font-mono">
            {scan.id}
            <span className="mx-2 text-slate-600" aria-hidden="true">·</span>
            {new Date(scan.createdAt).toLocaleString()}
            <span className="mx-2 text-slate-600" aria-hidden="true">·</span>
            {scan.isSimulated ? t.analysis.simulatedBadge : t.common.realScanLabel}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={() => {
              downloadPdfReport(scan, language);
              onNotify('success', 'PDF report downloaded.');
            }}
            className="inline-flex min-h-[40px] items-center gap-2 rounded-lg bg-purple-600 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-purple-500 whitespace-nowrap"
          >
            <Download className="h-4 w-4" />
            <span>{t.analysis.downloadPdf}</span>
          </button>
          <button
            type="button"
            onClick={() => {
              downloadTextFile(`qr-shadow-report-${scan.id}.txt`, buildTextReport(scan, language));
              onNotify('success', 'TXT report downloaded.');
            }}
            className="inline-flex min-h-[40px] items-center gap-2 rounded-lg border border-slate-700 px-4 py-2 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-800 whitespace-nowrap"
          >
            <FileText className="h-4 w-4" />
            <span>{t.analysis.downloadTxt}</span>
          </button>
        </div>
      </div>

      {/* Simulated warning banner */}
      {scan.isSimulated && (
        <div className="flex items-start gap-3 rounded-xl border border-orange-500/35 bg-orange-500/10 px-4 py-3 text-xs leading-relaxed text-orange-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-orange-400" />
          <span>{t.scanner.sampleWarning}</span>
        </div>
      )}

      {/* Main Forensic Split */}
      <section className="glass-panel-glow rounded-2xl p-6 sm:p-8">
        <div className="flex flex-col items-center gap-8 lg:flex-row lg:items-start">
          <RiskMeter
            score={scan.riskScore}
            riskLevel={scan.riskLevel}
            label={t.common.riskLabels[scan.riskLevel]}
            size={196}
          />

          <div className="min-w-0 flex-1 space-y-5 w-full">
            <div>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-medium text-slate-400">
                  {t.analysis.destinationUrl}
                </span>
                <button
                  type="button"
                  onClick={() => void handleCopy(defangUrl(scan.rawContent))}
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-purple-300 hover:text-purple-200"
                >
                  <Copy className="h-3.5 w-3.5" />
                  <span>{t.scanner.copyDefanged}</span>
                </button>
              </div>
              <div className="mt-2 rounded-lg border border-slate-800 bg-[#080910] p-3.5 font-mono text-xs sm:text-sm text-slate-100 break-all select-all">
                {defangUrl(scan.rawContent)}
              </div>
            </div>

            {/* Structured URL Anatomy Grid */}
            <div className="grid grid-cols-1 gap-x-8 gap-y-4 sm:grid-cols-2 lg:grid-cols-3 border-t border-slate-800/80 pt-5 text-sm">
              <div>
                <p className="text-xs text-slate-400">{t.analysis.domainName}</p>
                <p className="mt-1 font-mono text-xs text-slate-100 break-all">
                  {scan.domain || '—'}
                </p>
              </div>
              <div>
                <p className="text-xs text-slate-400">{t.analysis.protocol}</p>
                <p className="mt-1 font-mono text-xs text-slate-100">
                  {scan.protocol || '—'}
                </p>
              </div>
              <div>
                <p className="text-xs text-slate-400">{t.analysis.contentType}</p>
                <p className="mt-1 font-mono text-xs uppercase text-purple-300">
                  {scan.contentType}
                </p>
              </div>
              <div>
                <p className="text-xs text-slate-400">{t.analysis.urlLength}</p>
                <p className="mt-1 font-mono text-xs text-slate-100 tabular-nums">
                  {scan.urlLength} chars
                </p>
              </div>
              <div>
                <p className="text-xs text-slate-400">{t.analysis.subdomains}</p>
                <p className="mt-1 font-mono text-xs text-slate-100 tabular-nums">
                  {scan.subdomainDepth}
                </p>
              </div>
              <div>
                <p className="text-xs text-slate-400">{t.analysis.port}</p>
                <p className="mt-1 font-mono text-xs text-slate-100 tabular-nums">
                  {scan.port || 'Default'}
                </p>
              </div>
              <div className="sm:col-span-2 lg:col-span-2">
                <p className="text-xs text-slate-400">{t.analysis.pathLabel}</p>
                <p className="mt-1 font-mono text-xs text-slate-300 break-all">
                  {scan.path || '—'}
                  {scan.query ? scan.query : ''}
                </p>
              </div>
              <div>
                <p className="text-xs text-slate-400">{t.analysis.verificationLabel}</p>
                <p
                  className={`mt-1 text-xs font-semibold ${
                    scan.verificationStatus === 'verified_malicious'
                      ? 'text-red-400'
                      : scan.verificationStatus === 'external_checked'
                        ? 'text-emerald-400'
                        : 'text-orange-300'
                  }`}
                >
                  {t.common.verificationLabels[scan.verificationStatus]}
                </p>
              </div>
            </div>
          </div>
        </div>

        {/* Mandatory safety disclaimer */}
        <div className="mt-6 flex items-start gap-2.5 border-t border-slate-800/80 pt-4 text-xs text-slate-400">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-purple-400" />
          <span>{t.analysis.noSafetyGuarantee}</span>
        </div>
      </section>

      {/* AI Forensic Brief */}
      <section className="glass-panel rounded-xl p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <Sparkles className="h-4 w-4 text-purple-400" />
            <h2 className="text-base font-semibold text-slate-100">{t.analysis.aiSummaryTitle}</h2>
          </div>
          <button
            type="button"
            disabled={aiLoading}
            onClick={() => void handleGenerateAi()}
            className="inline-flex min-h-[38px] items-center gap-2 rounded-lg border border-purple-500/40 bg-purple-500/15 px-3.5 py-1.5 text-xs font-semibold text-purple-200 transition-colors hover:bg-purple-500/25 disabled:opacity-60 whitespace-nowrap"
          >
            <Sparkles className="h-3.5 w-3.5" />
            <span>{aiLoading ? t.analysis.generatingAi : t.analysis.generateAiSummary}</span>
          </button>
        </div>

        {aiSummaryText ? (
          <p className="mt-4 text-sm leading-relaxed text-slate-200">{aiSummaryText}</p>
        ) : (
          <p className="mt-3 text-xs text-slate-400">
            Generate a concise plain-language summary in both English and Tamil from the forensic findings above.
          </p>
        )}
      </section>

      {/* WHY IS IT DANGEROUS? — Plain-language explanations */}
      <section className="glass-panel rounded-xl p-6">
        <div className="mb-5 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="h-5 w-5 text-orange-400" />
            <h2 className="font-display text-lg font-bold text-white">
              {t.analysis.whyDangerous}
            </h2>
          </div>
          <span className="text-xs text-slate-400">
            {t.analysis.localHeuristics} · {localFindings.length} finding(s)
          </span>
        </div>

        {scan.findings.length === 0 ? (
          <div className="flex items-start gap-3 rounded-lg border border-emerald-500/25 bg-emerald-500/10 p-4 text-sm text-emerald-200">
            <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" />
            <span>{t.analysis.noFindings}</span>
          </div>
        ) : (
          <div className="divide-y divide-slate-800/80">
            {[...externalFindings, ...localFindings].map((finding) => (
              <article key={finding.id} className="py-5 first:pt-0 last:pb-0">
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <h3 className="text-sm font-semibold text-slate-100">
                    {language === 'ta' ? finding.titleTa : finding.titleEn}
                  </h3>
                  <div className="flex items-center gap-2 text-xs font-mono">
                    <span className={severityColor(finding.severity)}>
                      {finding.severity.toUpperCase()}
                    </span>
                    <span className="text-slate-600" aria-hidden="true">·</span>
                    <span className="text-slate-400">
                      {finding.category === 'external_intel'
                        ? t.analysis.externalIntel
                        : t.analysis.localHeuristics}
                    </span>
                    <span className="text-slate-600" aria-hidden="true">·</span>
                    <span className="text-slate-300 tabular-nums">+{finding.scoreImpact}</span>
                  </div>
                </div>

                <p className="mt-2 text-sm leading-relaxed text-slate-300">
                  {language === 'ta' ? finding.explanationTa : finding.explanationEn}
                </p>

                <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2 text-xs">
                  <p className="text-slate-400">
                    <span className="font-semibold text-slate-300">{t.analysis.evidence}:</span>{' '}
                    <span className="font-mono break-all">{finding.evidence}</span>
                  </p>
                  <p className="text-emerald-300">
                    <span className="font-semibold">{t.analysis.recommendation}:</span>{' '}
                    {language === 'ta' ? finding.recommendationTa : finding.recommendationEn}
                  </p>
                </div>
              </article>
            ))}
          </div>
        )}
      </section>

      {/* External Threat Intelligence Results */}
      <section className="glass-panel rounded-xl p-6">
        <div className="mb-4 flex items-center gap-2.5">
          <Globe className="h-5 w-5 text-purple-400" />
          <h2 className="text-base font-semibold text-slate-100">{t.analysis.externalIntel}</h2>
        </div>

        <div className="divide-y divide-slate-800/80">
          {scan.intelResults.map((intel) => {
            const statusColor =
              intel.status === 'malicious_match'
                ? 'text-red-400'
                : intel.status === 'suspicious_match'
                  ? 'text-orange-400'
                  : intel.status === 'clean_no_match'
                    ? 'text-emerald-400'
                    : 'text-slate-400';

            return (
              <div
                key={intel.provider}
                className="flex flex-col gap-1.5 py-4 first:pt-0 last:pb-0 sm:flex-row sm:items-start sm:justify-between"
              >
                <div className="min-w-0 flex-1 pr-4">
                  <p className="text-sm font-semibold text-slate-100">{intel.label}</p>
                  <p className="mt-1 text-xs leading-relaxed text-slate-400">
                    {language === 'ta' ? intel.summaryTa : intel.summaryEn}
                  </p>
                </div>
                <span className={`font-mono text-xs font-semibold uppercase whitespace-nowrap ${statusColor}`}>
                  {intel.status.replace(/_/g, ' ')}
                </span>
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}
