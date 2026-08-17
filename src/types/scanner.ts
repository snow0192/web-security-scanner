export type Severity = 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type Risk = 'EXCELLENT' | 'GOOD' | 'FAIR' | 'WEAK' | 'CRITICAL';

export type ScanMode = 'passive' | 'safe' | 'lab';

export type CheckStatus = 'passed' | 'warning' | 'failed' | 'info' | 'skipped';

export type FindingCategory =
  | 'headers'
  | 'cookies'
  | 'cors'
  | 'redirects'
  | 'tls'
  | 'disclosure'
  | 'errors'
  | 'methods'
  | 'forms'
  | 'misc';

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  category: FindingCategory;
  description: string;
  evidence: string;
  recommendation: string;
  confidence: number;
}

export interface CheckItem {
  label: string;
  status: CheckStatus;
  detail?: string;
}

export interface CheckResult {
  id: string;
  title: string;
  category: FindingCategory;
  items: CheckItem[];
  findings: Finding[];
  durationMs: number;
}

export interface ScanSummary {
  checks: number;
  passed: number;
  warnings: number;
  failures: number;
  info: number;
  findings: number;
  requests: number;
}

export interface ScanResult {
  version: string;
  target: string;
  mode: ScanMode;
  duration: number;
  score: number;
  risk: Risk;
  findings: Finding[];
  checks: CheckResult[];
  summary: ScanSummary;
}

export interface WebsecConfig {
  authorizedTargets: string[];
  maxRequests?: number;
  minRequestIntervalMs?: number;
  timeout?: number;
  maxRedirects?: number;
  userAgent?: string;
  labEndpoints?: string[];
}

export interface ScanOptions {
  mode: ScanMode;
  timeout: number;
  maxRedirects: number;
  userAgent?: string;
  config?: WebsecConfig;
  authorized?: boolean;
  verbose?: boolean;
  minRequestIntervalMs?: number;
  maxRequests?: number;
}

export const SEVERITY_RANK: Record<Severity, number> = {
  INFO: 0,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

export function severityRank(severity: Severity): number {
  return SEVERITY_RANK[severity];
}

export const SEVERITIES: Severity[] = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];

export const SCAN_MODES: ScanMode[] = ['passive', 'safe', 'lab'];

export function worstStatus(statuses: CheckStatus[]): CheckStatus {
  const order: CheckStatus[] = ['failed', 'warning', 'info', 'passed', 'skipped'];
  for (const s of order) {
    if (statuses.includes(s)) return s;
  }
  return 'skipped';
}
