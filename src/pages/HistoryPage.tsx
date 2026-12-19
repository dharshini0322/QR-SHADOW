import { useCallback, useEffect, useState } from 'react';
import { Download, Eye, Search, Trash2 } from 'lucide-react';
import type { Language, PageId, RiskLevel, ScanRecord } from '../shared/types';
import type { Translations } from '../lib/i18n';
import { defangUrl } from '../shared/threatEngine';
import { api } from '../lib/api';
import { triggerCsvDownload } from '../lib/reportGenerator';
import { ConfirmDialog } from '../components/ConfirmDialog';

interface HistoryPageProps {
  language: Language;
  t: Translations;
  refreshTick: number;
  onSelectScan: (scan: ScanRecord) => void;
  onNavigate: (page: PageId) => void;
  onHistoryChanged: () => void;
  onNotify: (type: 'success' | 'error' | 'info', text: string) => void;
}

export function HistoryPage({
  t,
  refreshTick,
  onSelectScan,
  onNavigate,
  onHistoryChanged,
  onNotify,
}: HistoryPageProps) {
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [riskFilter, setRiskFilter] = useState<'ALL' | RiskLevel>('ALL');
  const [pendingDelete, setPendingDelete] = useState<string | null>(null);
  const [confirmClearOpen, setConfirmClearOpen] = useState(false);

  const loadScans = useCallback(async () => {
    setLoading(true);
    try {
      const data = await api.listScans({
        search: search.trim() || undefined,
        riskLevel: riskFilter === 'ALL' ? undefined : riskFilter,
      });
      setScans(data);
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Unable to load history.');
    } finally {
      setLoading(false);
    }
  }, [search, riskFilter, onNotify]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadScans();
    }, 150);
    return () => window.clearTimeout(timer);
  }, [loadScans, refreshTick]);

  const handleDeleteOne = async (id: string) => {
    try {
      await api.deleteScan(id);
      setPendingDelete(null);
      onHistoryChanged();
      void loadScans();
      onNotify('success', `Deleted ${id}`);
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Failed to delete record.');
    }
  };

  const handleClearAll = async () => {
    try {
      await api.clearAllScans();
      setConfirmClearOpen(false);
      onHistoryChanged();
      void loadScans();
      onNotify('success', 'All scan history cleared.');
    } catch (err) {
      onNotify('error', err instanceof Error ? err.message : 'Failed to clear history.');
    }
  };

  return (
    <div className="space-y-6 animate-page-enter">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold text-white">{t.history.title}</h1>
          <p className="mt-1.5 text-sm text-slate-400">{t.history.subtitle}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            disabled={scans.length === 0}
            onClick={() => {
              triggerCsvDownload();
              onNotify('success', 'CSV export started.');
            }}
            className="inline-flex min-h-[40px] items-center gap-2 rounded-lg border border-slate-700 px-4 py-2 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-800 disabled:opacity-40 whitespace-nowrap"
          >
            <Download className="h-4 w-4" />
            <span>{t.history.exportCsv}</span>
          </button>
          <button
            type="button"
            disabled={scans.length === 0 && !search && riskFilter === 'ALL'}
            onClick={() => setConfirmClearOpen(true)}
            className="inline-flex min-h-[40px] items-center gap-2 rounded-lg border border-red-500/35 bg-red-500/10 px-4 py-2 text-xs font-medium text-red-300 transition-colors hover:bg-red-500/20 disabled:opacity-40 whitespace-nowrap"
          >
            <Trash2 className="h-4 w-4" />
            <span>{t.history.clearAll}</span>
          </button>
        </div>
      </div>

      {/* Search & Filter Toolbar */}
      <div className="glass-panel rounded-xl p-4 flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <div className="relative flex-1 max-w-md">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t.history.searchPlaceholder}
            className="w-full rounded-lg border border-slate-700 bg-[#080910] py-2 pl-9 pr-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-purple-500 focus:outline-none focus:ring-2 focus:ring-purple-500/30"
          />
        </div>

        <div className="flex flex-wrap items-center gap-1 rounded-lg border border-slate-800 bg-[#080910] p-1">
          {(
            [
              { id: 'ALL', label: t.history.filterAll },
              { id: 'LOW RISK', label: t.common.riskLabels['LOW RISK'] },
              { id: 'SUSPICIOUS', label: t.common.riskLabels.SUSPICIOUS },
              { id: 'HIGH RISK', label: t.common.riskLabels['HIGH RISK'] },
            ] as const
          ).map((f) => (
            <button
              key={f.id}
              type="button"
              onClick={() => setRiskFilter(f.id)}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                riskFilter === f.id
                  ? 'bg-purple-600 text-white'
                  : 'text-slate-400 hover:text-slate-100'
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>
      </div>

      {/* History Table */}
      <div className="glass-panel rounded-xl overflow-hidden">
        {loading ? (
          <div className="p-6 space-y-3">
            {[1, 2, 3, 4].map((row) => (
              <div key={row} className="h-12 animate-pulse rounded-lg bg-slate-800/50" />
            ))}
          </div>
        ) : scans.length === 0 ? (
          <div className="p-12 text-center">
            <h2 className="text-base font-semibold text-slate-100">{t.history.emptyTitle}</h2>
            <p className="mt-1.5 text-sm text-slate-400">{t.history.emptySubtitle}</p>
            <button
              type="button"
              onClick={() => onNavigate('scanner')}
              className="mt-5 rounded-lg bg-purple-600 px-5 py-2.5 text-sm font-semibold text-white hover:bg-purple-500"
            >
              {t.startScan}
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-800 bg-[#0b0d17] text-xs font-medium text-slate-400">
                  <th className="px-5 py-3.5">{t.history.colId}</th>
                  <th className="px-5 py-3.5">{t.history.colTarget}</th>
                  <th className="px-5 py-3.5">{t.history.colDate}</th>
                  <th className="px-5 py-3.5 text-right">{t.history.colScore}</th>
                  <th className="px-5 py-3.5">{t.history.colLevel}</th>
                  <th className="px-5 py-3.5 text-right">{t.history.colActions}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {scans.map((scan) => {
                  const riskColor =
                    scan.riskLevel === 'HIGH RISK'
                      ? 'text-red-400'
                      : scan.riskLevel === 'SUSPICIOUS'
                        ? 'text-orange-400'
                        : 'text-emerald-400';

                  return (
                    <tr key={scan.id} className="transition-colors hover:bg-slate-800/35">
                      <td className="px-5 py-3.5 font-mono text-xs text-purple-300 whitespace-nowrap">
                        {scan.id}
                      </td>
                      <td className="px-5 py-3.5 max-w-[300px]">
                        <p className="truncate font-mono text-xs text-slate-200">
                          {defangUrl(scan.rawContent)}
                        </p>
                        <p className="mt-0.5 text-xs text-slate-500">
                          {scan.isSimulated ? t.common.simulatedLabel : scan.source}
                          <span className="mx-1.5" aria-hidden="true">·</span>
                          {scan.findings.filter((f) => f.severity !== 'info').length} indicators
                        </p>
                      </td>
                      <td className="px-5 py-3.5 font-mono text-xs text-slate-400 whitespace-nowrap tabular-nums">
                        {new Date(scan.createdAt).toLocaleString()}
                      </td>
                      <td className={`px-5 py-3.5 text-right font-mono text-xs font-bold tabular-nums ${riskColor}`}>
                        {scan.riskScore}
                      </td>
                      <td className={`px-5 py-3.5 text-xs font-semibold whitespace-nowrap ${riskColor}`}>
                        {t.common.riskLabels[scan.riskLevel]}
                      </td>
                      <td className="px-5 py-3.5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => onSelectScan(scan)}
                            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-1.5 text-xs text-slate-200 hover:border-purple-500/50 hover:text-white"
                          >
                            <Eye className="h-3.5 w-3.5" />
                            <span>{t.history.viewReport}</span>
                          </button>
                          <button
                            type="button"
                            onClick={() => setPendingDelete(scan.id)}
                            aria-label={`${t.history.deleteRecord} ${scan.id}`}
                            className="inline-flex items-center justify-center rounded-lg border border-red-500/30 p-1.5 text-red-300 hover:bg-red-500/15"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <ConfirmDialog
        open={pendingDelete !== null}
        title={t.history.confirmDeleteTitle}
        body={t.history.confirmDeleteBody}
        confirmLabel={t.history.confirm}
        cancelLabel={t.history.cancel}
        onCancel={() => setPendingDelete(null)}
        onConfirm={() => {
          if (pendingDelete) void handleDeleteOne(pendingDelete);
        }}
      />

      <ConfirmDialog
        open={confirmClearOpen}
        title={t.history.confirmClearTitle}
        body={t.history.confirmClearBody}
        confirmLabel={t.history.clearAll}
        cancelLabel={t.history.cancel}
        onCancel={() => setConfirmClearOpen(false)}
        onConfirm={() => void handleClearAll()}
      />
    </div>
  );
}
