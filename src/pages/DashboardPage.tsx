import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowRight, History, QrCode, ShieldCheck, ShieldAlert, AlertTriangle } from 'lucide-react';
import type { DashboardStats, IntegrationStatus, Language, PageId, ScanRecord } from '../shared/types';
import type { Translations } from '../lib/i18n';
import { defangUrl } from '../shared/threatEngine';

const HERO_BACKDROP = '/src/assets/images/qr_shadow_hero_1797685534136.jpg';

interface DashboardPageProps {
  stats: DashboardStats | null;
  status: IntegrationStatus | null;
  loading: boolean;
  language: Language;
  t: Translations;
  onNavigate: (page: PageId) => void;
  onSelectScan: (scan: ScanRecord) => void;
}

export function DashboardPage({
  stats,
  status,
  loading,
  language,
  t,
  onNavigate,
  onSelectScan,
}: DashboardPageProps) {
  const hasExternalFeed = Boolean(
    status?.googleSafeBrowsing.configured ||
      status?.virusTotal.configured ||
      status?.urlhaus.configured,
  );

  const pieData = stats
    ? [
        { name: t.common.riskLabels['LOW RISK'], value: stats.lowRiskCount, color: '#22c55e' },
        { name: t.common.riskLabels.SUSPICIOUS, value: stats.suspiciousCount, color: '#f97316' },
        { name: t.common.riskLabels['HIGH RISK'], value: stats.highRiskCount, color: '#ef4444' },
      ].filter((d) => d.value > 0)
    : [];

  return (
    <div className="space-y-8 animate-page-enter">
      {/* Hero Banner with bespoke generated QR prism artwork */}
      <section className="relative overflow-hidden rounded-2xl border border-purple-500/25 bg-[#0c0e18] min-h-[248px]">
        <img
          src={HERO_BACKDROP}
          alt="QR SHADOW futuristic prism laboratory"
          referrerPolicy="no-referrer"
          className="absolute inset-0 h-full w-full object-cover object-right opacity-85"
          onError={(e) => {
            (e.currentTarget as HTMLImageElement).style.display = 'none';
          }}
        />
        <div className="absolute inset-0 bg-gradient-to-r from-[#080910] via-[#080910]/90 to-[#080910]/30" />

        <div className="relative z-10 flex flex-col justify-between gap-6 p-7 sm:p-9 lg:max-w-2xl">
          <div>
            <p className="text-xs font-medium tracking-widest text-purple-300 uppercase">
              {t.tagline}
            </p>
            <h1 className="font-display mt-3 text-3xl sm:text-4xl font-bold tracking-tight text-white [text-wrap:balance]">
              {t.welcomeTitle}
            </h1>
            <p className="mt-3 text-sm sm:text-base leading-relaxed text-slate-300 max-w-xl">
              {t.welcomeSubtitle}
            </p>
            <p className="mt-3 text-xs text-slate-400">
              {t.stats.monitoringStatus}:{' '}
              <span className="text-emerald-400 font-medium">
                {hasExternalFeed ? t.stats.monitoringHybrid : t.stats.monitoringLocal}
              </span>
              {stats && stats.simulatedCount > 0 && (
                <>
                  <span className="mx-2 text-slate-600" aria-hidden="true">·</span>
                  <span className="text-orange-300">{t.stats.simulatedNote}</span>
                </>
              )}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={() => onNavigate('scanner')}
              className="inline-flex min-h-[42px] items-center gap-2 rounded-lg bg-purple-600 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-purple-500 whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-purple-400"
            >
              <QrCode className="h-4 w-4" />
              <span>{t.startScan}</span>
            </button>
            <button
              type="button"
              onClick={() => onNavigate('history')}
              className="inline-flex min-h-[42px] items-center gap-2 rounded-lg border border-slate-700 bg-[#0b0d17]/80 px-5 py-2.5 text-sm font-medium text-slate-200 transition-colors hover:border-purple-500/50 hover:text-white whitespace-nowrap"
            >
              <History className="h-4 w-4" />
              <span>{t.viewHistory}</span>
            </button>
          </div>
        </div>
      </section>

      {/* Primary KPI Strip */}
      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {[
          {
            label: t.stats.totalScanned,
            value: stats?.totalScans ?? 0,
            sub: `${t.stats.avgScore}: ${stats?.avgRiskScore ?? 0}/100`,
            color: 'text-purple-300',
            icon: QrCode,
            border: 'border-purple-500/25',
          },
          {
            label: t.stats.lowRisk,
            value: stats?.lowRiskCount ?? 0,
            sub: `${stats && stats.totalScans > 0 ? Math.round((stats.lowRiskCount / stats.totalScans) * 100) : 0}% of total`,
            color: 'text-emerald-400',
            icon: ShieldCheck,
            border: 'border-emerald-500/20',
          },
          {
            label: t.stats.suspicious,
            value: stats?.suspiciousCount ?? 0,
            sub: `${stats && stats.totalScans > 0 ? Math.round((stats.suspiciousCount / stats.totalScans) * 100) : 0}% of total`,
            color: 'text-orange-400',
            icon: AlertTriangle,
            border: 'border-orange-500/20',
          },
          {
            label: t.stats.highRisk,
            value: stats?.highRiskCount ?? 0,
            sub: `${stats?.verifiedMaliciousCount ?? 0} verified malicious`,
            color: 'text-red-400',
            icon: ShieldAlert,
            border: 'border-red-500/25',
          },
        ].map((card) => {
          const Icon = card.icon;
          return (
            <div
              key={card.label}
              className={`glass-panel rounded-xl border ${card.border} p-5 transition-colors hover:border-purple-500/40`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-slate-400">{card.label}</span>
                <Icon className={`h-4 w-4 shrink-0 ${card.color}`} />
              </div>
              {loading ? (
                <div className="mt-3 h-9 w-20 animate-pulse rounded bg-slate-800/80" />
              ) : (
                <p className={`font-display mt-3 text-3xl font-bold tabular-nums ${card.color}`}>
                  {card.value}
                </p>
              )}
              <p className="mt-1.5 text-xs text-slate-500 tabular-nums">{card.sub}</p>
            </div>
          );
        })}
      </section>

      {/* Visualization Row */}
      <section className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="glass-panel rounded-xl p-6 xl:col-span-2">
          <div className="mb-5">
            <h2 className="text-base font-semibold text-slate-100">{t.charts.activityTitle}</h2>
            <p className="mt-1 text-xs text-slate-400">{t.charts.activitySubtitle}</p>
          </div>
          <div className="h-[260px] w-full">
            {stats && stats.recentActivity.some((d) => d.total > 0) ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={stats.recentActivity} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" vertical={false} />
                  <XAxis dataKey="date" tick={{ fill: '#94a3b8', fontSize: 12 }} axisLine={false} tickLine={false} />
                  <YAxis allowDecimals={false} tick={{ fill: '#94a3b8', fontSize: 12 }} axisLine={false} tickLine={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f111c',
                      borderColor: 'rgba(168,85,247,0.35)',
                      borderRadius: '8px',
                      color: '#f1f5f9',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="low" stackId="a" name={t.common.riskLabels['LOW RISK']} fill="#22c55e" radius={[0, 0, 2, 2]} />
                  <Bar dataKey="suspicious" stackId="a" name={t.common.riskLabels.SUSPICIOUS} fill="#f97316" />
                  <Bar dataKey="high" stackId="a" name={t.common.riskLabels['HIGH RISK']} fill="#ef4444" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex h-full items-center justify-center rounded-lg border border-dashed border-slate-800 text-sm text-slate-500">
                {t.charts.noData}
              </div>
            )}
          </div>
        </div>

        <div className="glass-panel rounded-xl p-6 flex flex-col">
          <div className="mb-4">
            <h2 className="text-base font-semibold text-slate-100">{t.charts.riskDistTitle}</h2>
            <p className="mt-1 text-xs text-slate-400">
              {stats?.realCount ?? 0} real · {stats?.simulatedCount ?? 0} simulated
            </p>
          </div>
          <div className="h-[190px] w-full">
            {pieData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={pieData}
                    cx="50%"
                    cy="50%"
                    innerRadius={52}
                    outerRadius={78}
                    paddingAngle={4}
                    dataKey="value"
                  >
                    {pieData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} stroke="none" />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f111c',
                      borderColor: 'rgba(148,163,184,0.2)',
                      borderRadius: '8px',
                      color: '#f1f5f9',
                      fontSize: '12px',
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex h-full items-center justify-center rounded-lg border border-dashed border-slate-800 text-xs text-slate-500">
                {t.charts.noData}
              </div>
            )}
          </div>
          <div className="mt-auto space-y-2 border-t border-slate-800/70 pt-4 text-xs">
            {[
              { label: t.common.riskLabels['LOW RISK'], count: stats?.lowRiskCount ?? 0, color: 'text-emerald-400' },
              { label: t.common.riskLabels.SUSPICIOUS, count: stats?.suspiciousCount ?? 0, color: 'text-orange-400' },
              { label: t.common.riskLabels['HIGH RISK'], count: stats?.highRiskCount ?? 0, color: 'text-red-400' },
            ].map((row) => (
              <div key={row.label} className="flex items-center justify-between">
                <span className="text-slate-300">{row.label}</span>
                <span className={`font-mono font-semibold tabular-nums ${row.color}`}>{row.count}</span>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Bottom Split: Top Indicators & Recent Scan Table */}
      <section className="grid grid-cols-1 gap-6 xl:grid-cols-5">
        <div className="glass-panel rounded-xl p-6 xl:col-span-2">
          <h2 className="text-base font-semibold text-slate-100">{t.charts.topIndicatorsTitle}</h2>
          <div className="mt-5 space-y-4">
            {stats && stats.topIndicators.length > 0 ? (
              stats.topIndicators.map((ind) => {
                const maxCount = stats.topIndicators[0].count || 1;
                const widthPct = Math.max(8, Math.round((ind.count / maxCount) * 100));
                return (
                  <div key={ind.code}>
                    <div className="flex items-baseline justify-between gap-3 text-xs">
                      <span className="truncate text-slate-200">
                        {language === 'ta' ? ind.labelTa : ind.labelEn}
                      </span>
                      <span className="font-mono text-purple-300 tabular-nums shrink-0">
                        {ind.count}
                      </span>
                    </div>
                    <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                      <div
                        className="h-full rounded-full bg-gradient-to-r from-purple-500 to-emerald-400"
                        style={{ width: `${widthPct}%` }}
                      />
                    </div>
                  </div>
                );
              })
            ) : (
              <p className="py-8 text-center text-xs text-slate-500">{t.charts.noData}</p>
            )}
          </div>
        </div>

        <div className="glass-panel rounded-xl p-6 xl:col-span-3">
          <div className="mb-4 flex items-center justify-between gap-3">
            <h2 className="text-base font-semibold text-slate-100">{t.charts.recentTitle}</h2>
            <button
              type="button"
              onClick={() => onNavigate('history')}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-purple-300 transition-colors hover:text-purple-200 whitespace-nowrap"
            >
              <span>{t.viewHistory}</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>

          {stats && stats.recentScans.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-800 text-xs font-medium text-slate-400">
                    <th className="pb-3 pr-4">{t.history.colTarget}</th>
                    <th className="pb-3 pr-4 text-right">{t.history.colScore}</th>
                    <th className="pb-3 text-right">{t.history.colLevel}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {stats.recentScans.map((scan) => {
                    const riskColor =
                      scan.riskLevel === 'HIGH RISK'
                        ? 'text-red-400'
                        : scan.riskLevel === 'SUSPICIOUS'
                          ? 'text-orange-400'
                          : 'text-emerald-400';
                    return (
                      <tr
                        key={scan.id}
                        onClick={() => onSelectScan(scan)}
                        className="cursor-pointer transition-colors hover:bg-slate-800/40"
                      >
                        <td className="py-3 pr-4 max-w-[300px]">
                          <p className="truncate font-mono text-xs text-slate-200">
                            {defangUrl(scan.domain || scan.rawContent)}
                          </p>
                          <p className="mt-0.5 text-xs text-slate-500">
                            {scan.id}
                            <span className="mx-1.5" aria-hidden="true">·</span>
                            {scan.isSimulated ? t.common.simulatedLabel : scan.source}
                          </p>
                        </td>
                        <td className={`py-3 pr-4 text-right font-mono text-xs font-semibold tabular-nums ${riskColor}`}>
                          {scan.riskScore}
                        </td>
                        <td className={`py-3 text-right text-xs font-semibold whitespace-nowrap ${riskColor}`}>
                          {t.common.riskLabels[scan.riskLevel]}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-slate-800 py-10 text-center">
              <p className="text-sm text-slate-400">{t.charts.noData}</p>
              <button
                type="button"
                onClick={() => onNavigate('scanner')}
                className="mt-4 rounded-lg bg-purple-600 px-4 py-2 text-xs font-semibold text-white hover:bg-purple-500"
              >
                {t.startScan}
              </button>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
