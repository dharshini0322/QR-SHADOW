import {
  FileText,
  History,
  Info,
  Languages,
  LayoutDashboard,
  Menu,
  QrCode,
  Settings,
  ShieldAlert,
  X,
} from 'lucide-react';
import { useState } from 'react';
import type { Language, PageId } from '../shared/types';
import type { Translations } from '../lib/i18n';

const EMBLEM_SRC = '/src/assets/images/qr_shadow_emblem_1797685532498.jpg';

interface SidebarProps {
  activePage: PageId;
  onNavigate: (page: PageId) => void;
  language: Language;
  onToggleLanguage: (lang: Language) => void;
  t: Translations;
}

const NAV_ITEMS: Array<{ id: PageId; icon: typeof LayoutDashboard }> = [
  { id: 'dashboard', icon: LayoutDashboard },
  { id: 'scanner', icon: QrCode },
  { id: 'analysis', icon: ShieldAlert },
  { id: 'history', icon: History },
  { id: 'reports', icon: FileText },
  { id: 'about', icon: Info },
  { id: 'settings', icon: Settings },
];

export function Sidebar({
  activePage,
  onNavigate,
  language,
  onToggleLanguage,
  t,
}: SidebarProps) {
  const [mobileOpen, setMobileOpen] = useState(false);

  const handleSelect = (page: PageId) => {
    onNavigate(page);
    setMobileOpen(false);
  };

  const renderBrand = () => (
    <button
      type="button"
      onClick={() => handleSelect('dashboard')}
      className="flex items-center gap-3 text-left group focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-purple-500 rounded-lg"
    >
      <div className="h-10 w-10 shrink-0 overflow-hidden rounded-lg border border-purple-500/35 bg-[#080910]">
        <img
          src={EMBLEM_SRC}
          alt="QR SHADOW Emblem"
          referrerPolicy="no-referrer"
          className="h-full w-full object-cover"
          onError={(e) => {
            (e.currentTarget as HTMLImageElement).style.display = 'none';
          }}
        />
      </div>
      <span className="font-display text-lg font-bold tracking-wider text-slate-100 whitespace-nowrap group-hover:text-purple-300 transition-colors">
        {t.brandName}
      </span>
    </button>
  );

  const renderNavContent = () => (
    <div className="flex h-full flex-col justify-between p-5">
      <div>
        <div className="mb-8 flex items-center justify-between">
          {renderBrand()}
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            aria-label="Close navigation"
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100 lg:hidden"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex flex-col gap-1.5" aria-label="Primary Navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activePage === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleSelect(item.id)}
                aria-current={isActive ? 'page' : undefined}
                className={`flex min-h-[42px] w-full items-center gap-3 rounded-lg px-3.5 py-2.5 text-sm font-medium transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-purple-500 ${
                  isActive
                    ? 'bg-purple-500/18 text-purple-200 border border-purple-500/35'
                    : 'text-slate-400 border border-transparent hover:bg-slate-800/60 hover:text-slate-100'
                }`}
              >
                <Icon className={`h-4 w-4 shrink-0 ${isActive ? 'text-purple-400' : ''}`} />
                <span className="truncate">{t.nav[item.id]}</span>
              </button>
            );
          })}
        </nav>
      </div>

      <div className="mt-8 border-t border-slate-800/80 pt-5">
        <div className="mb-2.5 flex items-center gap-2 text-xs text-slate-400">
          <Languages className="h-3.5 w-3.5" />
          <span>Language / மொழி</span>
        </div>
        <div className="grid grid-cols-2 gap-1 rounded-lg bg-[#090b14] p-1 border border-slate-800">
          <button
            type="button"
            onClick={() => onToggleLanguage('en')}
            className={`rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
              language === 'en'
                ? 'bg-purple-600 text-white'
                : 'text-slate-400 hover:text-slate-100'
            }`}
          >
            {t.common.english}
          </button>
          <button
            type="button"
            onClick={() => onToggleLanguage('ta')}
            className={`rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
              language === 'ta'
                ? 'bg-purple-600 text-white'
                : 'text-slate-400 hover:text-slate-100'
            }`}
          >
            {t.common.tamil}
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <>
      {/* Mobile Header Bar (kept well under 15% viewport height) */}
      <header className="sticky top-0 z-30 flex items-center justify-between gap-4 border-b border-slate-800/80 bg-[#080910]/90 px-4 py-3 backdrop-blur-md lg:hidden">
        {renderBrand()}
        <button
          type="button"
          onClick={() => setMobileOpen(true)}
          aria-label="Open navigation menu"
          className="flex h-10 w-10 items-center justify-center rounded-lg border border-slate-800 bg-slate-900/70 text-slate-200 hover:border-purple-500/40"
        >
          <Menu className="h-5 w-5" />
        </button>
      </header>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-xs"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative z-10 h-full w-72 border-r border-slate-800 bg-[#0b0d17]">
            {renderNavContent()}
          </aside>
        </div>
      )}

      {/* Desktop Fixed Sidebar */}
      <aside className="hidden lg:fixed lg:inset-y-0 lg:left-0 lg:z-20 lg:flex lg:w-64 lg:flex-col border-r border-slate-800/80 bg-[#0b0d17]/95 backdrop-blur-md">
        {renderNavContent()}
      </aside>
    </>
  );
}
