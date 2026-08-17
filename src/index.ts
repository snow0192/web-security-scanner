export { scan, validateConfig, hasRelevantFindings, modeLabel } from './scanner/scanner.js';
export { HttpClient } from './scanner/request.js';
export type { HttpResult, HttpClientOptions, RequestOptions } from './scanner/request.js';
export { authorizeTarget, isAllowlisted } from './scanner/scope.js';
export type { ScopeDecision, ScopeReason } from './scanner/scope.js';
export { RateLimiter } from './scanner/rate-limit.js';
export { RULES, ruleList, ruleMeta, makeFinding } from './rules/index.js';
export type { RuleMeta } from './rules/index.js';
export { computeScore, riskForScore } from './scoring/score.js';
export { renderScanReport } from './reporters/terminal.js';
export { renderJson } from './reporters/json.js';
export { renderSarif } from './reporters/sarif.js';
export { VERSION } from './version.js';
export * from './utils/errors.js';
export type {
  CheckItem,
  CheckResult,
  CheckStatus,
  Finding,
  FindingCategory,
  Risk,
  ScanMode,
  ScanOptions,
  ScanResult,
  ScanSummary,
  Severity,
  WebsecConfig,
} from './types/scanner.js';
export { SEVERITIES, SEVERITY_RANK, severityRank, worstStatus } from './types/scanner.js';
