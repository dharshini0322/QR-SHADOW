import type {
  AppSettings,
  DashboardStats,
  IntegrationStatus,
  ScanRecord,
  ScanSource,
} from '../shared/types';

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
    ...init,
  });
  const data = (await response.json().catch(() => ({}))) as T & { error?: string };
  if (!response.ok) {
    throw new Error(data.error || `Request failed (${response.status})`);
  }
  return data;
}

export const api = {
  getStatus: () => requestJson<IntegrationStatus>('/api/status'),
  getDashboard: () => requestJson<DashboardStats>('/api/dashboard'),
  listScans: (params?: { search?: string; riskLevel?: string; source?: string }) => {
    const query = new URLSearchParams();
    if (params?.search) query.set('search', params.search);
    if (params?.riskLevel && params.riskLevel !== 'ALL') query.set('riskLevel', params.riskLevel);
    if (params?.source && params.source !== 'ALL') query.set('source', params.source);
    const qs = query.toString();
    return requestJson<ScanRecord[]>(`/api/scans${qs ? `?${qs}` : ''}`);
  },
  getScan: (id: string) => requestJson<ScanRecord>(`/api/scans/${encodeURIComponent(id)}`),
  analyzePayload: (content: string, source: ScanSource, isSimulated = false) =>
    requestJson<ScanRecord>('/api/analyze', {
      method: 'POST',
      body: JSON.stringify({ content, source, isSimulated }),
    }),
  generateAiSummary: (scanId: string) =>
    requestJson<ScanRecord>('/api/ai-explain', {
      method: 'POST',
      body: JSON.stringify({ scanId }),
    }),
  deleteScan: (id: string) =>
    requestJson<{ deleted: boolean; id: string }>(`/api/scans/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  clearAllScans: () =>
    requestJson<{ cleared: boolean; deletedCount: number }>('/api/scans', {
      method: 'DELETE',
    }),
  getSettings: () => requestJson<AppSettings>('/api/settings'),
  updateSettings: (partial: Partial<AppSettings>) =>
    requestJson<AppSettings>('/api/settings', {
      method: 'PUT',
      body: JSON.stringify(partial),
    }),
};
