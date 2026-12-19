import { Database, EyeOff, Globe, Languages, Lock, QrCode, ShieldCheck } from 'lucide-react';
import type { Translations } from '../lib/i18n';

interface AboutPageProps {
  t: Translations;
}

export function AboutPage({ t }: AboutPageProps) {
  const layers = [
    {
      icon: QrCode,
      title: '1. Zero-Execution Decoding',
      desc: 'Uploaded images (PNG, JPG, JPEG, WEBP) and live camera frames are decoded inside browser memory via Canvas and jsQR. File extensions and binary magic bytes are verified before decoding.',
    },
    {
      icon: ShieldCheck,
      title: '2. Deterministic Heuristic Scoring',
      desc: 'Fifteen local checks evaluate protocols, IP literals, Punycode/IDN homographs, embedded credentials, redirect parameters, URL shorteners, unusual ports, brand impersonation, and dangerous downloads.',
    },
    {
      icon: Globe,
      title: '3. Backend Threat Intelligence',
      desc: 'Optional server-side lookups query Google Safe Browsing, VirusTotal, and URLhaus over hardcoded endpoints with API keys kept strictly in backend environment variables.',
    },
    {
      icon: Languages,
      title: '4. Bilingual Shadow Trace & AI Brief',
      desc: 'Every detected indicator includes plain-language English and Tamil explanations plus actionable recommendations. Optional Gemini AI summaries further distill forensic findings.',
    },
    {
      icon: Database,
      title: '5. Persistent SQLite Forensic Archive',
      desc: 'Scan records, structured findings, and settings persist in a local SQLite database using parameterized queries, supporting search, filtering, PDF/TXT generation, and safe CSV export.',
    },
  ];

  const stack = [
    'React 19 & TypeScript',
    'Tailwind CSS v4',
    'Node.js & Express API',
    'SQLite (node:sqlite DatabaseSync)',
    'jsQR Decoder & QRCode Generator',
    'Recharts Visualizations',
    'jsPDF Forensic Reports',
    'Google GenAI Interactions API',
  ];

  return (
    <div className="space-y-8 animate-page-enter max-w-5xl">
      <div>
        <h1 className="font-display text-2xl sm:text-3xl font-bold text-white">{t.about.title}</h1>
        <p className="mt-1.5 text-sm text-slate-400">{t.about.subtitle}</p>
      </div>

      <section className="glass-panel-glow rounded-2xl p-6 sm:p-8 space-y-3">
        <p className="text-xs font-semibold tracking-widest text-purple-300 uppercase">
          {t.tagline}
        </p>
        <h2 className="font-display text-xl font-bold text-white">{t.about.missionTitle}</h2>
        <p className="text-sm leading-relaxed text-slate-300 max-w-3xl">{t.about.missionBody}</p>
      </section>

      <section className="space-y-4">
        <h2 className="font-display text-lg font-bold text-white">{t.about.architectureTitle}</h2>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {layers.map((layer) => {
            const Icon = layer.icon;
            return (
              <div key={layer.title} className="glass-panel rounded-xl p-5 flex items-start gap-4">
                <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border border-purple-500/30 bg-purple-500/10 text-purple-300">
                  <Icon className="h-5 w-5" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-slate-100">{layer.title}</h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-slate-400">{layer.desc}</p>
                </div>
              </div>
            );
          })}
        </div>
      </section>

      <section className="glass-panel rounded-xl p-6 flex items-start gap-4">
        <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-300">
          <EyeOff className="h-5 w-5" />
        </div>
        <div>
          <h2 className="text-base font-semibold text-slate-100">{t.about.ethicsTitle}</h2>
          <p className="mt-1.5 text-sm leading-relaxed text-slate-300">{t.about.ethicsBody}</p>
        </div>
      </section>

      <section className="glass-panel rounded-xl p-6">
        <div className="mb-4 flex items-center gap-2">
          <Lock className="h-4 w-4 text-purple-400" />
          <h2 className="text-base font-semibold text-slate-100">{t.about.techStackTitle}</h2>
        </div>
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4 text-xs text-slate-300">
          {stack.map((item) => (
            <div key={item} className="rounded-lg border border-slate-800 bg-[#080910] px-3.5 py-2.5">
              {item}
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
