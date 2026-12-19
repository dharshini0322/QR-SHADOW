import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { analyzeQrContent } from '../src/shared/threatEngine.ts';
import type {
  AppSettings,
  ContentType,
  DashboardStats,
  RiskLevel,
  ScanRecord,
  ScanSource,
  ThreatFinding,
  ThreatIntelResult,
  VerificationStatus,
} from '../src/shared/types.ts';

const DATA_DIR = path.resolve(process.cwd(), 'data');
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const DB_PATH = path.join(DATA_DIR, 'qr-shadow.sqlite');
const db = new DatabaseSync(DB_PATH);

db.exec(`
  CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    raw_content TEXT NOT NULL,
    content_type TEXT NOT NULL,
    normalized_url TEXT,
    protocol TEXT,
    domain TEXT,
    port TEXT,
    path TEXT,
    query TEXT,
    subdomain_depth INTEGER DEFAULT 0,
    url_length INTEGER DEFAULT 0,
    risk_score INTEGER NOT NULL,
    risk_level TEXT NOT NULL,
    source TEXT NOT NULL,
    is_simulated INTEGER DEFAULT 0,
    verification_status TEXT NOT NULL,
    findings_json TEXT NOT NULL,
    intel_json TEXT NOT NULL,
    ai_summary_en TEXT,
    ai_summary_ta TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );
`);

export function generateScanId(): string {
  const datePart = new Date().toISOString().slice(0, 10).replace(/-/g, '');
  const rand = crypto.randomBytes(2).toString('hex').toUpperCase();
  return `QRS-${datePart}-${rand}`;
}

interface RawScanRow {
  id: string;
  raw_content: string;
  content_type: string;
  normalized_url: string | null;
  protocol: string | null;
  domain: string | null;
  port: string | null;
  path: string | null;
  query: string | null;
  subdomain_depth: number;
  url_length: number;
  risk_score: number;
  risk_level: string;
  source: string;
  is_simulated: number;
  verification_status: string;
  findings_json: string;
  intel_json: string;
  ai_summary_en: string | null;
  ai_summary_ta: string | null;
  created_at: string;
}

function rowToScanRecord(row: RawScanRow): ScanRecord {
  let findings: ThreatFinding[] = [];
  let intelResults: ThreatIntelResult[] = [];
  try {
    findings = JSON.parse(row.findings_json) as ThreatFinding[];
  } catch {
    findings = [];
  }
  try {
    intelResults = JSON.parse(row.intel_json) as ThreatIntelResult[];
  } catch {
    intelResults = [];
  }

  return {
    id: row.id,
    rawContent: row.raw_content,
    contentType: row.content_type as ContentType,
    normalizedUrl: row.normalized_url,
    protocol: row.protocol,
    domain: row.domain,
    port: row.port,
    path: row.path,
    query: row.query,
    subdomainDepth: row.subdomain_depth,
    urlLength: row.url_length,
    riskScore: row.risk_score,
    riskLevel: row.risk_level as RiskLevel,
    source: row.source as ScanSource,
    isSimulated: row.is_simulated === 1,
    verificationStatus: row.verification_status as VerificationStatus,
    findings,
    intelResults,
    aiSummaryEn: row.ai_summary_en,
    aiSummaryTa: row.ai_summary_ta,
    createdAt: row.created_at,
  };
}

export function insertScan(record: ScanRecord): ScanRecord {
  const stmt = db.prepare(`
    INSERT INTO scans (
      id, raw_content, content_type, normalized_url, protocol, domain, port, path, query,
      subdomain_depth, url_length, risk_score, risk_level, source, is_simulated,
      verification_status, findings_json, intel_json, ai_summary_en, ai_summary_ta, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  stmt.run(
    record.id,
    record.rawContent,
    record.contentType,
    record.normalizedUrl,
    record.protocol,
    record.domain,
    record.port,
    record.path,
    record.query,
    record.subdomainDepth,
    record.urlLength,
    record.riskScore,
    record.riskLevel,
    record.source,
    record.isSimulated ? 1 : 0,
    record.verificationStatus,
    JSON.stringify(record.findings),
    JSON.stringify(record.intelResults),
    record.aiSummaryEn,
    record.aiSummaryTa,
    record.createdAt,
  );
  return record;
}

export function listScans(options?: { search?: string; riskLevel?: string; source?: string }): ScanRecord[] {
  const clauses: string[] = [];
  const params: Array<string> = [];

  if (options?.search && options.search.trim()) {
    const pattern = `%${options.search.trim().toLowerCase()}%`;
    clauses.push('(LOWER(id) LIKE ? OR LOWER(raw_content) LIKE ? OR LOWER(COALESCE(domain, \'\')) LIKE ?)');
    params.push(pattern, pattern, pattern);
  }
  if (
    options?.riskLevel &&
    ['LOW RISK', 'SUSPICIOUS', 'HIGH RISK'].includes(options.riskLevel)
  ) {
    clauses.push('risk_level = ?');
    params.push(options.riskLevel);
  }
  if (
    options?.source &&
    ['upload', 'camera', 'manual', 'sample'].includes(options.source)
  ) {
    clauses.push('source = ?');
    params.push(options.source);
  }

  const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  const stmt = db.prepare(`SELECT * FROM scans ${where} ORDER BY created_at DESC`);
  const rows = stmt.all(...params) as unknown as RawScanRow[];
  return rows.map(rowToScanRecord);
}

export function getScanById(id: string): ScanRecord | null {
  const stmt = db.prepare('SELECT * FROM scans WHERE id = ?');
  const row = stmt.get(id) as unknown as RawScanRow | undefined;
  return row ? rowToScanRecord(row) : null;
}

export function updateScanAiSummary(id: string, summaryEn: string, summaryTa: string): ScanRecord | null {
  const stmt = db.prepare('UPDATE scans SET ai_summary_en = ?, ai_summary_ta = ? WHERE id = ?');
  stmt.run(summaryEn, summaryTa, id);
  return getScanById(id);
}

export function deleteScanById(id: string): boolean {
  const stmt = db.prepare('DELETE FROM scans WHERE id = ?');
  const result = stmt.run(id);
  return result.changes > 0;
}

export function clearAllScans(): number {
  const stmt = db.prepare('DELETE FROM scans');
  const result = stmt.run();
  return Number(result.changes);
}

export function getTotalScanCount(): number {
  const row = db.prepare('SELECT COUNT(*) AS count FROM scans').get() as unknown as { count: number };
  return row.count;
}

export function getSettings(): AppSettings {
  const rows = db.prepare('SELECT key, value FROM settings').all() as unknown as Array<{ key: string; value: string }>;
  const map = new Map<string, string>();
  for (const row of rows) {
    map.set(row.key, row.value);
  }
  return {
    language: map.get('language') === 'ta' ? 'ta' : 'en',
    enableExternalIntel: map.get('enableExternalIntel') !== 'false',
    enableAnimations: map.get('enableAnimations') !== 'false',
    autoRunAiExplanation: map.get('autoRunAiExplanation') === 'true',
  };
}

export function saveSettings(partial: Partial<AppSettings>): AppSettings {
  const upsert = db.prepare(
    'INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
  );
  if (partial.language === 'en' || partial.language === 'ta') {
    upsert.run('language', partial.language);
  }
  if (typeof partial.enableExternalIntel === 'boolean') {
    upsert.run('enableExternalIntel', String(partial.enableExternalIntel));
  }
  if (typeof partial.enableAnimations === 'boolean') {
    upsert.run('enableAnimations', String(partial.enableAnimations));
  }
  if (typeof partial.autoRunAiExplanation === 'boolean') {
    upsert.run('autoRunAiExplanation', String(partial.autoRunAiExplanation));
  }
  return getSettings();
}

export function getDashboardStats(): DashboardStats {
  const scans = listScans();
  let lowRiskCount = 0;
  let suspiciousCount = 0;
  let highRiskCount = 0;
  let simulatedCount = 0;
  let verifiedMaliciousCount = 0;
  let totalScore = 0;

  const dayMap = new Map<string, { date: string; total: number; low: number; suspicious: number; high: number }>();
  const indicatorMap = new Map<string, { code: string; labelEn: string; labelTa: string; count: number }>();
  const sourceMap = new Map<string, number>();

  // Prepare last 7 days buckets
  for (let i = 6; i >= 0; i -= 1) {
    const d = new Date();
    d.setDate(d.getDate() - i);
    const key = d.toISOString().slice(0, 10);
    dayMap.set(key, {
      date: d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' }),
      total: 0,
      low: 0,
      suspicious: 0,
      high: 0,
    });
  }

  for (const scan of scans) {
    totalScore += scan.riskScore;
    if (scan.isSimulated) simulatedCount += 1;
    if (scan.verificationStatus === 'verified_malicious') verifiedMaliciousCount += 1;

    if (scan.riskLevel === 'LOW RISK') lowRiskCount += 1;
    else if (scan.riskLevel === 'SUSPICIOUS') suspiciousCount += 1;
    else highRiskCount += 1;

    const dayKey = scan.createdAt.slice(0, 10);
    const bucket = dayMap.get(dayKey);
    if (bucket) {
      bucket.total += 1;
      if (scan.riskLevel === 'LOW RISK') bucket.low += 1;
      else if (scan.riskLevel === 'SUSPICIOUS') bucket.suspicious += 1;
      else bucket.high += 1;
    }

    sourceMap.set(scan.source, (sourceMap.get(scan.source) ?? 0) + 1);

    for (const f of scan.findings) {
      if (f.severity === 'info') continue;
      const existing = indicatorMap.get(f.code);
      if (existing) {
        existing.count += 1;
      } else {
        indicatorMap.set(f.code, {
          code: f.code,
          labelEn: f.titleEn,
          labelTa: f.titleTa,
          count: 1,
        });
      }
    }
  }

  const topIndicators = Array.from(indicatorMap.values())
    .sort((a, b) => b.count - a.count)
    .slice(0, 6);

  const sourceBreakdown = Array.from(sourceMap.entries()).map(([source, count]) => ({
    source,
    count,
  }));

  return {
    totalScans: scans.length,
    lowRiskCount,
    suspiciousCount,
    highRiskCount,
    simulatedCount,
    realCount: scans.length - simulatedCount,
    verifiedMaliciousCount,
    avgRiskScore: scans.length > 0 ? Math.round(totalScore / scans.length) : 0,
    recentActivity: Array.from(dayMap.values()),
    topIndicators,
    sourceBreakdown,
    recentScans: scans.slice(0, 6),
  };
}

// Seed initial clearly labeled simulated sample records ONLY once on first launch
function seedInitialSamplesIfNeeded(): void {
  const seededFlag = db.prepare("SELECT value FROM settings WHERE key = 'seeded_samples_v1'").get() as
    | { value: string }
    | undefined;
  if (seededFlag) return;

  const currentCount = getTotalScanCount();
  if (currentCount === 0) {
    const now = Date.now();
    const samples: Array<{ payload: string; offsetHours: number; suffix: string }> = [
      {
        payload: 'https://www.wikipedia.org/wiki/QR_code',
        offsetHours: 2,
        suffix: 'DEMO1',
      },
      {
        payload:
          'https://paypal.com.secure-account-update-check.verify-session.xyz/webscr/login/confirm?redirect=https://evil-destination.example/steal&urgent=1',
        offsetHours: 5,
        suffix: 'DEMO2',
      },
      {
        payload: 'http://198.51.100.42:8080/banking/login/verify.apk',
        offsetHours: 26,
        suffix: 'DEMO3',
      },
      {
        payload: 'https://bit.ly/3xDemoCheck',
        offsetHours: 30,
        suffix: 'DEMO4',
      },
      {
        payload: 'http://example-portal-demo.info/member-area',
        offsetHours: 54,
        suffix: 'DEMO5',
      },
      {
        payload: 'https://hdfc-kyc-urgent-verify.top/account/otp-confirm/reward',
        offsetHours: 80,
        suffix: 'DEMO6',
      },
    ];

    for (const sample of samples) {
      const analysis = analyzeQrContent(sample.payload);
      const createdAt = new Date(now - sample.offsetHours * 60 * 60 * 1000).toISOString();
      const intelResults: ThreatIntelResult[] = [
        {
          provider: 'google_safe_browsing',
          label: 'Google Safe Browsing',
          configured: Boolean(process.env.SAFE_BROWSING_API_KEY?.trim()),
          status: 'simulated',
          summaryEn: 'Simulated demonstration entry — not verified against live threat feeds.',
          summaryTa: 'மாதிரி சோதனை பதிவு — நேரடி அச்சுறுத்தல் தரவுத்தளத்துடன் சரிபார்க்கப்படவில்லை.',
          checkedAt: createdAt,
        },
        {
          provider: 'virustotal',
          label: 'VirusTotal',
          configured: Boolean(process.env.VIRUSTOTAL_API_KEY?.trim()),
          status: 'simulated',
          summaryEn: 'Simulated demonstration entry — scored locally for academic showcase.',
          summaryTa: 'மாதிரி சோதனை பதிவு — கல்வி நோக்கத்திற்காக உள்ளூரில் மதிப்பிடப்பட்டது.',
          checkedAt: createdAt,
        },
        {
          provider: 'urlhaus',
          label: 'URLhaus (abuse.ch)',
          configured: Boolean(process.env.URLHAUS_AUTH_KEY?.trim()),
          status: 'simulated',
          summaryEn: 'Simulated demonstration entry — local heuristic rules applied.',
          summaryTa: 'மாதிரி சோதனை பதிவு — உள்ளூர் விதிகள் மட்டுமே பயன்படுத்தப்பட்டன.',
          checkedAt: createdAt,
        },
      ];

      insertScan({
        id: `QRS-SAMPLE-${sample.suffix}`,
        rawContent: sample.payload,
        contentType: analysis.structure.contentType,
        normalizedUrl: analysis.structure.normalizedUrl,
        protocol: analysis.structure.protocol,
        domain: analysis.structure.domain,
        port: analysis.structure.port,
        path: analysis.structure.path,
        query: analysis.structure.query,
        subdomainDepth: analysis.structure.subdomainDepth,
        urlLength: analysis.structure.urlLength,
        riskScore: analysis.riskScore,
        riskLevel: analysis.riskLevel,
        source: 'sample',
        isSimulated: true,
        verificationStatus: analysis.riskScore >= 30 ? 'unverified_suspicious' : 'local_only',
        findings: analysis.findings,
        intelResults,
        aiSummaryEn: null,
        aiSummaryTa: null,
        createdAt,
      });
    }
  }

  db.prepare(
    "INSERT INTO settings (key, value) VALUES ('seeded_samples_v1', 'true') ON CONFLICT(key) DO NOTHING",
  ).run();
}

seedInitialSamplesIfNeeded();
