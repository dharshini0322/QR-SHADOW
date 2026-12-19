import { Database, Globe, Languages, ShieldCheck, Sparkles } from 'lucide-react';
import type { AppSettings, IntegrationStatus, Language } from '../shared/types';
import type { Translations } from '../lib/i18n';

interface SettingsPageProps {
  settings: AppSettings;
  status: IntegrationStatus | null;
  t: Translations;
  onUpdateSettings: (partial: Partial<AppSettings>) => Promise<void>;
}

export function SettingsPage({
  settings,
  status,
  t,
  onUpdateSettings,
}: SettingsPageProps) {
  const integrations = status
    ? [
        { name: 'Google Safe Browsing API', env: status.googleSafeBrowsing.envVar, configured: status.googleSafeBrowsing.configured },
        { name: 'VirusTotal API v3', env: status.virusTotal.envVar, configured: status.virusTotal.configured },
        { name: 'URLhaus (abuse.ch)', env: status.urlhaus.envVar, configured: status.urlhaus.configured },
        { name: 'Gemini AI Forensic Brief', env: status.gemini.envVar, configured: status.gemini.configured },
      ]
    : [];

  return (
    <div className="space-y-6 animate-page-enter max-w-4xl">
      <div>
        <h1 className="font-display text-2xl sm:text-3xl font-bold text-white">{t.settings.title}</h1>
        <p className="mt-1.5 text-sm text-slate-400">{t.settings.subtitle}</p>
      </div>

      {/* Preferences Panel */}
      <section className="glass-panel rounded-2xl divide-y divide-slate-800/80">
        {/* Language */}
        <div className="flex flex-col gap-4 p-6 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-3.5">
            <Languages className="mt-0.5 h-5 w-5 shrink-0 text-purple-400" />
            <div>
              <h2 className="text-sm font-semibold text-slate-100">{t.settings.languageTitle}</h2>
              <p className="mt-1 text-xs text-slate-400">{t.settings.languageDesc}</p>
            </div>
          </div>

          <div className="flex items-center gap-1 rounded-lg border border-slate-800 bg-[#080910] p-1 shrink-0 w-fit">
            {(['en', 'ta'] as Language[]).map((lang) => (
              <button
                key={lang}
                type="button"
                onClick={() => void onUpdateSettings({ language: lang })}
                className={`rounded-md px-3.5 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap ${
                  settings.language === lang
                    ? 'bg-purple-600 text-white'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                {lang === 'en' ? t.common.english : t.common.tamil}
              </button>
            ))}
          </div>
        </div>

        {/* External Intel Toggle */}
        <div className="flex items-center justify-between gap-4 p-6">
          <div className="flex items-start gap-3.5">
            <Globe className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" />
            <div>
              <h2 className="text-sm font-semibold text-slate-100">{t.settings.externalIntelTitle}</h2>
              <p className="mt-1 text-xs text-slate-400 max-w-xl">{t.settings.externalIntelDesc}</p>
            </div>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={settings.enableExternalIntel}
            onClick={() => void onUpdateSettings({ enableExternalIntel: !settings.enableExternalIntel })}
            className={`relative h-6 w-11 shrink-0 rounded-full transition-colors ${
              settings.enableExternalIntel ? 'bg-emerald-500' : 'bg-slate-700'
            }`}
          >
            <span
              className={`absolute top-0.5 left-0.5 h-5 w-5 rounded-full bg-white transition-transform ${
                settings.enableExternalIntel ? 'translate-x-5' : 'translate-x-0'
              }`}
            />
          </button>
        </div>

        {/* Animations Toggle */}
        <div className="flex items-center justify-between gap-4 p-6">
          <div className="flex items-start gap-3.5">
            <Sparkles className="mt-0.5 h-5 w-5 shrink-0 text-purple-400" />
            <div>
              <h2 className="text-sm font-semibold text-slate-100">{t.settings.animationsTitle}</h2>
              <p className="mt-1 text-xs text-slate-400 max-w-xl">{t.settings.animationsDesc}</p>
            </div>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={settings.enableAnimations}
            onClick={() => void onUpdateSettings({ enableAnimations: !settings.enableAnimations })}
            className={`relative h-6 w-11 shrink-0 rounded-full transition-colors ${
              settings.enableAnimations ? 'bg-purple-600' : 'bg-slate-700'
            }`}
          >
            <span
              className={`absolute top-0.5 left-0.5 h-5 w-5 rounded-full bg-white transition-transform ${
                settings.enableAnimations ? 'translate-x-5' : 'translate-x-0'
              }`}
            />
          </button>
        </div>
      </section>

      {/* Server-side Integrations Readiness (read-only; never exposes or collects secret keys in UI) */}
      <section className="glass-panel rounded-2xl p-6 space-y-4">
        <div className="flex items-start gap-3">
          <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-purple-400" />
          <div>
            <h2 className="text-base font-semibold text-slate-100">{t.settings.integrationsTitle}</h2>
            <p className="mt-1 text-xs text-slate-400">{t.settings.integrationsDesc}</p>
          </div>
        </div>

        <div className="divide-y divide-slate-800/80 border-t border-slate-800/80">
          {integrations.map((item) => (
            <div
              key={item.name}
              className="flex flex-wrap items-center justify-between gap-2 py-3.5 text-sm"
            >
              <div>
                <p className="font-medium text-slate-100">{item.name}</p>
                <p className="mt-0.5 font-mono text-xs text-slate-500">{item.env}</p>
              </div>
              <span
                className={`text-xs font-semibold ${
                  item.configured ? 'text-emerald-400' : 'text-slate-400'
                }`}
              >
                {item.configured ? t.settings.configured : t.settings.notConfigured}
              </span>
            </div>
          ))}
        </div>
      </section>

      {/* Persistent Database Status */}
      <section className="glass-panel rounded-2xl p-6 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3.5">
          <Database className="h-5 w-5 text-emerald-400" />
          <div>
            <h2 className="text-sm font-semibold text-slate-100">{t.settings.databaseTitle}</h2>
            <p className="mt-0.5 text-xs text-slate-400">
              {status?.database.engine || 'SQLite'}
            </p>
          </div>
        </div>
        <span className="font-mono text-sm font-semibold text-emerald-400 tabular-nums">
          {status?.database.totalRecords ?? 0} records persisted
        </span>
      </section>
    </div>
  );
}
