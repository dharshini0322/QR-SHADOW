/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useState } from 'react';
import type {
  AppSettings,
  DashboardStats,
  IntegrationStatus,
  Language,
  PageId,
  ScanRecord,
} from './shared/types';
import { getTranslations } from './lib/i18n';
import { api } from './lib/api';
import { ParticleField } from './components/ParticleField';
import { Sidebar } from './components/Sidebar';
import { ToastHost, type ToastMessage } from './components/ToastHost';
import { DashboardPage } from './pages/DashboardPage';
import { ScannerPage } from './pages/ScannerPage';
import { AnalysisPage } from './pages/AnalysisPage';
import { HistoryPage } from './pages/HistoryPage';
import { ReportsPage } from './pages/ReportsPage';
import { AboutPage } from './pages/AboutPage';
import { SettingsPage } from './pages/SettingsPage';

const DEFAULT_SETTINGS: AppSettings = {
  language: 'en',
  enableExternalIntel: true,
  enableAnimations: true,
  autoRunAiExplanation: false,
};

export default function App() {
  const [activePage, setActivePage] = useState<PageId>('dashboard');
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);
  const [status, setStatus] = useState<IntegrationStatus | null>(null);
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loadingDashboard, setLoadingDashboard] = useState(true);
  const [selectedScan, setSelectedScan] = useState<ScanRecord | null>(null);
  const [refreshTick, setRefreshTick] = useState(0);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const t = getTranslations(settings.language);

  const notify = useCallback((type: 'success' | 'error' | 'info', text: string) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setToasts((prev) => [...prev.slice(-3), { id, type, text }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((item) => item.id !== id));
    }, 4500);
  }, []);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const refreshTelemetry = useCallback(async () => {
    try {
      const [dashboardData, statusData] = await Promise.all([
        api.getDashboard(),
        api.getStatus(),
      ]);
      setStats(dashboardData);
      setStatus(statusData);
      setSelectedScan((prev) => prev ?? dashboardData.recentScans[0] ?? null);
    } catch (err) {
      notify('error', err instanceof Error ? err.message : 'Unable to reach backend API.');
    } finally {
      setLoadingDashboard(false);
    }
  }, [notify]);

  useEffect(() => {
    let active = true;
    api
      .getSettings()
      .then((loaded) => {
        if (active) setSettings(loaded);
      })
      .catch(() => {
        // Keep defaults if settings fail transiently
      });
    void refreshTelemetry();
    return () => {
      active = false;
    };
  }, [refreshTelemetry]);

  const handleUpdateSettings = useCallback(
    async (partial: Partial<AppSettings>) => {
      try {
        const updated = await api.updateSettings(partial);
        setSettings(updated);
        notify('success', getTranslations(updated.language).settings.saveSuccess);
      } catch (err) {
        notify('error', err instanceof Error ? err.message : 'Failed to save settings.');
      }
    },
    [notify],
  );

  const handleToggleLanguage = useCallback(
    (lang: Language) => {
      if (lang === settings.language) return;
      void handleUpdateSettings({ language: lang });
    },
    [settings.language, handleUpdateSettings],
  );

  const handleScanComplete = useCallback(
    (record: ScanRecord, autoOpen: boolean) => {
      setSelectedScan(record);
      setRefreshTick((tick) => tick + 1);
      void refreshTelemetry();
      if (autoOpen) {
        setActivePage('analysis');
      }
    },
    [refreshTelemetry],
  );

  const handleSelectScan = useCallback((scan: ScanRecord) => {
    setSelectedScan(scan);
    setActivePage('analysis');
  }, []);

  const handleHistoryChanged = useCallback(() => {
    setRefreshTick((tick) => tick + 1);
    void refreshTelemetry();
  }, [refreshTelemetry]);

  return (
    <div className="min-h-screen bg-[#080910] text-slate-100 relative">
      <ParticleField enabled={settings.enableAnimations} />

      <Sidebar
        activePage={activePage}
        onNavigate={setActivePage}
        language={settings.language}
        onToggleLanguage={handleToggleLanguage}
        t={t}
      />

      <main className="relative z-10 lg:pl-64 min-h-screen flex flex-col">
        <div className="mx-auto w-full max-w-[1280px] flex-1 px-4 py-6 sm:px-6 lg:px-10 lg:py-8">
          {activePage === 'dashboard' && (
            <DashboardPage
              stats={stats}
              status={status}
              loading={loadingDashboard}
              language={settings.language}
              t={t}
              onNavigate={setActivePage}
              onSelectScan={handleSelectScan}
            />
          )}

          {activePage === 'scanner' && (
            <ScannerPage
              language={settings.language}
              t={t}
              enableAnimations={settings.enableAnimations}
              onScanComplete={handleScanComplete}
              onNotify={notify}
            />
          )}

          {activePage === 'analysis' && (
            <AnalysisPage
              scan={selectedScan}
              language={settings.language}
              t={t}
              onNavigate={setActivePage}
              onScanUpdated={(updated) => {
                setSelectedScan(updated);
                setRefreshTick((tick) => tick + 1);
              }}
              onNotify={notify}
            />
          )}

          {activePage === 'history' && (
            <HistoryPage
              language={settings.language}
              t={t}
              refreshTick={refreshTick}
              onSelectScan={handleSelectScan}
              onNavigate={setActivePage}
              onHistoryChanged={handleHistoryChanged}
              onNotify={notify}
            />
          )}

          {activePage === 'reports' && (
            <ReportsPage
              language={settings.language}
              t={t}
              selectedScan={selectedScan}
              refreshTick={refreshTick}
              onNavigate={setActivePage}
              onNotify={notify}
            />
          )}

          {activePage === 'about' && <AboutPage t={t} />}

          {activePage === 'settings' && (
            <SettingsPage
              settings={settings}
              status={status}
              t={t}
              onUpdateSettings={handleUpdateSettings}
            />
          )}
        </div>

        <footer className="mt-auto border-t border-slate-900/90 px-4 py-4 sm:px-6 lg:px-10 text-xs text-slate-500">
          <div className="mx-auto flex max-w-[1280px] flex-wrap items-center justify-between gap-2">
            <span>QR SHADOW</span>
            <span>{t.tagline}</span>
          </div>
        </footer>
      </main>

      <ToastHost toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
}
