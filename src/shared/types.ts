export type Language = 'en' | 'ta';

export type RiskLevel = 'LOW RISK' | 'SUSPICIOUS' | 'HIGH RISK';

export type FindingSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export type FindingCategory = 'local_heuristic' | 'external_intel';

export type ContentType =
  | 'url'
  | 'text'
  | 'wifi'
  | 'mailto'
  | 'tel'
  | 'sms'
  | 'script_uri'
  | 'data_uri';

export type ScanSource = 'upload' | 'camera' | 'manual' | 'sample';

export type VerificationStatus =
  | 'local_only'
  | 'external_checked'
  | 'verified_malicious'
  | 'unverified_suspicious';

export interface ThreatFinding {
  id: string;
  code: string;
  severity: FindingSeverity;
  scoreImpact: number;
  category: FindingCategory;
  verified: boolean;
  evidence: string;
  titleEn: string;
  titleTa: string;
  explanationEn: string;
  explanationTa: string;
  recommendationEn: string;
  recommendationTa: string;
}

export type IntelProviderStatus =
  | 'not_configured'
  | 'clean_no_match'
  | 'malicious_match'
  | 'suspicious_match'
  | 'unavailable'
  | 'skipped_non_url'
  | 'simulated';

export interface ThreatIntelResult {
  provider: 'google_safe_browsing' | 'virustotal' | 'urlhaus';
  label: string;
  configured: boolean;
  status: IntelProviderStatus;
  summaryEn: string;
  summaryTa: string;
  checkedAt: string;
  details?: string;
}

export interface UrlStructure {
  contentType: ContentType;
  normalizedUrl: string | null;
  protocol: string | null;
  domain: string | null;
  port: string | null;
  path: string | null;
  query: string | null;
  fragment: string | null;
  subdomainDepth: number;
  urlLength: number;
  hasCredentials: boolean;
  isIpBased: boolean;
  isPunycode: boolean;
  isShortener: boolean;
  defangedUrl: string;
}

export interface ScanRecord {
  id: string;
  rawContent: string;
  contentType: ContentType;
  normalizedUrl: string | null;
  protocol: string | null;
  domain: string | null;
  port: string | null;
  path: string | null;
  query: string | null;
  subdomainDepth: number;
  urlLength: number;
  riskScore: number;
  riskLevel: RiskLevel;
  source: ScanSource;
  isSimulated: boolean;
  verificationStatus: VerificationStatus;
  findings: ThreatFinding[];
  intelResults: ThreatIntelResult[];
  aiSummaryEn: string | null;
  aiSummaryTa: string | null;
  createdAt: string;
}

export interface DashboardStats {
  totalScans: number;
  lowRiskCount: number;
  suspiciousCount: number;
  highRiskCount: number;
  simulatedCount: number;
  realCount: number;
  verifiedMaliciousCount: number;
  avgRiskScore: number;
  recentActivity: Array<{
    date: string;
    total: number;
    low: number;
    suspicious: number;
    high: number;
  }>;
  topIndicators: Array<{
    code: string;
    labelEn: string;
    labelTa: string;
    count: number;
  }>;
  sourceBreakdown: Array<{
    source: string;
    count: number;
  }>;
  recentScans: ScanRecord[];
}

export interface AppSettings {
  language: Language;
  enableExternalIntel: boolean;
  enableAnimations: boolean;
  autoRunAiExplanation: boolean;
}

export interface IntegrationStatus {
  gemini: { configured: boolean; envVar: string };
  googleSafeBrowsing: { configured: boolean; envVar: string };
  virusTotal: { configured: boolean; envVar: string };
  urlhaus: { configured: boolean; envVar: string; publicLookupSupported: boolean };
  database: { engine: string; persistent: boolean; totalRecords: number };
}

export type PageId =
  | 'dashboard'
  | 'scanner'
  | 'analysis'
  | 'history'
  | 'reports'
  | 'about'
  | 'settings';
