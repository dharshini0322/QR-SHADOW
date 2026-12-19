import { useEffect, useState } from 'react';
import { Download, FileSpreadsheet, FileText } from 'lucide-react';
import type { Language, PageId, ScanRecord } from '../shared/types';
import type { Translations } from '../lib/i18n';
import { api } from '../lib/api';
import {
  buildTextReport,
  downloadPdfReport,
  downloadTextFile,
  triggerCsvDownload,
} from '../lib/reportGenerator';

interface ReportsPageProps {
  language: Language;
  t: Translations;
  selectedScan: ScanRecord | null;
  refreshTick: number;
  onNavigate: (page: PageId) => void;
  onNotify: (type: 'success' | 'error' | 'info', text: string) => void;
}

export function ReportsPage({
  language,
  t,
  selectedScan,
  refreshTick,
  onNavigate,
  onNotify,
}: ReportsPageProps) {
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [activeId, setActiveId] = useState<string>(selectedScan?.id || '');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    setLoading(true);
    api
      .listScans()
      .then((records) => {
        if (!active) return;
        setScans(records);
        if (selectedScan && records.some((r) => r.id === selectedScan.id)) {
          setActiveId(selectedScan.id);
        } else if (records.length > 0 && !records.some((r) => r.id === activeId)) {
          setActiveId(records[0].id);
        }
      })
      .catch(() => {
        if (active) setScans([]);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [refreshTick, selectedScan]);

  const currentScan = scans.find((s) => s.id === activeId) || null;
  const previewText = currentScan ? buildTextReport(currentScan, language) : '';

  return (
    <div className="space-y-6 animate-page-enter">
      <div>
        <h1 className="font-display text-2xl sm:text-3xl font-bold text-white">{t.reports.title}</h1>
        <p className="mt-1.5 text-sm text-slate-400">{t.reports.subtitle}</p>
      </div>

      {/* Download Format Cards */}
      <section className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <div className="glass-panel rounded-xl p-6 flex flex-col justify-between gap-5">
          <div>
            <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-purple-500/35 bg-purple-500/10 text-purple-300">
              <Download className="h-5 w-5" />
            </div>
            <h2 className="mt-4 text-base font-semibold text-slate-100">{t.reports.pdfCardTitle}</h2>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-400">{t.reports.pdfCardDesc}</p>
          </div>
          <button
            type="button"
            disabled={!currentScan}
            onClick={() => {
              if (!currentScan) return;
              downloadPdfReport(currentScan, language);
              onNotify('success', `PDF downloaded for ${currentScan.id}`);
            }}
            className="w-full rounded-lg bg-purple-600 px-4 py-2.5 text-xs font-semibold text-white transition-colors hover:bg-purple-500 disabled:opacity-40"
          >
            {t.reports.downloadPdfBtn}
          </button>
        </div>

        <div className="glass-panel rounded-xl p-6 flex flex-col justify-between gap-5">
          <div>
            <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-300">
              <FileText className="h-5 w-5" />
            </div>
            <h2 className="mt-4 text-base font-semibold text-slate-100">{t.reports.txtCardTitle}</h2>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-400">{t.reports.txtCardDesc}</p>
          </div>
          <button
            type="button"
            disabled={!currentScan}
            onClick={() => {
              if (!currentScan) return;
              downloadTextFile(`qr-shadow-report-${currentScan.id}.txt`, previewText);
              onNotify('success', `TXT report downloaded for ${currentScan.id}`);
            }}
            className="w-full rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-xs font-semibold text-emerald-200 transition-colors hover:bg-emerald-500/20 disabled:opacity-40"
          >
            {t.reports.downloadTxtBtn}
          </button>
        </div>

        <div className="glass-panel rounded-xl p-6 flex flex-col justify-between gap-5">
          <div>
            <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-slate-700 bg-slate-800/50 text-slate-200">
              <FileSpreadsheet className="h-5 w-5" />
            </div>
            <h2 className="mt-4 text-base font-semibold text-slate-100">{t.reports.csvCardTitle}</h2>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-400">{t.reports.csvCardDesc}</p>
          </div>
          <button
            type="button"
            disabled={scans.length === 0}
            onClick={() => {
              triggerCsvDownload();
              onNotify('success', 'CSV scan archive downloaded.');
            }}
            className="w-full rounded-lg border border-slate-700 px-4 py-2.5 text-xs font-semibold text-slate-200 transition-colors hover:bg-slate-800 disabled:opacity-40"
          >
            {t.reports.downloadCsvBtn}
          </button>
        </div>
      </section>

      {/* Selector & Live Preview */}
      {loading ? (
        <div className="glass-panel h-64 animate-pulse rounded-xl" />
      ) : scans.length === 0 ? (
        <div className="glass-panel rounded-xl p-10 text-center">
          <p className="text-sm text-slate-400">{t.reports.noScansTitle}</p>
          <button
            type="button"
            onClick={() => onNavigate('scanner')}
            className="mt-4 rounded-lg bg-purple-600 px-4 py-2 text-xs font-semibold text-white hover:bg-purple-500"
          >
            {t.startScan}
          </button>
        </div>
      ) : (
        <section className="glass-panel rounded-xl p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <label htmlFor="report-scan-select" className="text-sm font-semibold text-slate-100">
              {t.reports.selectScan}
            </label>
            <select
              id="report-scan-select"
              value={activeId}
              onChange={(e) => setActiveId(e.target.value)}
              className="rounded-lg border border-slate-700 bg-[#080910] px-3 py-2 font-mono text-xs text-slate-100 focus:border-purple-500 focus:outline-none max-w-full"
            >
              {scans.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.id} — {s.riskScore}/100 ({s.riskLevel}) — {(s.domain || s.rawContent).slice(0, 42)}
                </option>
              ))}
            </select>
          </div>

          <div>
            <p className="mb-2 text-xs text-slate-400">{t.reports.previewTitle}</p>
            <pre className="max-h-[420px] overflow-auto rounded-lg border border-slate-800 bg-[#080910] p-4 font-mono text-xs leading-relaxed text-slate-300 whitespace-pre-wrap break-words">
              {previewText}
            </pre>
          </div>
        </section>
      )}
    </div>
  );
}
