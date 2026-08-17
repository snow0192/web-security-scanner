import { RequestBudgetExceededError } from '../utils/errors.js';
import { UnauthorizedTargetError } from '../utils/errors.js';
import { ConfigError } from '../utils/errors.js';
import { isLocalAddress, parseTargetUrl, httpsVariant } from '../utils/url.js';
import { VERSION } from '../version.js';
import type {
  CheckResult,
  Finding,
  ScanMode,
  ScanOptions,
  ScanResult,
  ScanSummary,
  WebsecConfig,
} from '../types/scanner.js';
import { worstStatus } from '../types/scanner.js';
import {
  cookiesCheck,
  corsCheck,
  formsCheck,
  headersCheck,
  informationDisclosureCheck,
  labEndpointsCheck,
  methodsCheck,
  miscCheck,
  redirectsCheck,
  tlsCheck,
} from '../checks/index.js';
import type { Check, CheckContext } from '../checks/context.js';
import { HttpClient } from './request.js';
import { authorizeTarget } from './scope.js';
import { DEFAULT_USER_AGENT } from './safety.js';
import { computeScore } from '../scoring/score.js';

export const DEFAULT_CONFIG: WebsecConfig = {
  authorizedTargets: [],
  maxRequests: 60,
  minRequestIntervalMs: 40,
  timeout: 10000,
  maxRedirects: 5,
  userAgent: DEFAULT_USER_AGENT,
};

export function validateConfig(raw: unknown): WebsecConfig {
  if (typeof raw !== 'object' || raw === null) {
    throw new ConfigError('Configuration must be a JSON object.');
  }
  const data = raw as Record<string, unknown>;
  const authorizedTargets = data.authorizedTargets;
  if (authorizedTargets !== undefined && !Array.isArray(authorizedTargets)) {
    throw new ConfigError('"authorizedTargets" must be an array of hostnames.');
  }
  for (const entry of authorizedTargets ?? []) {
    if (typeof entry !== 'string') {
      throw new ConfigError('"authorizedTargets" entries must be strings.');
    }
  }
  const numericKeys = ['maxRequests', 'minRequestIntervalMs', 'timeout', 'maxRedirects'] as const;
  for (const key of numericKeys) {
    const value = data[key];
    if (
      value !== undefined &&
      (typeof value !== 'number' || !Number.isFinite(value) || value < 0)
    ) {
      throw new ConfigError(`"${key}" must be a non-negative number.`);
    }
  }
  const labEndpoints = data.labEndpoints;
  if (labEndpoints !== undefined && !Array.isArray(labEndpoints)) {
    throw new ConfigError('"labEndpoints" must be an array of paths.');
  }
  const userAgent = data.userAgent;
  if (userAgent !== undefined && typeof userAgent !== 'string') {
    throw new ConfigError('"userAgent" must be a string.');
  }
  return {
    authorizedTargets: (authorizedTargets as string[]) ?? [],
    maxRequests: data.maxRequests as number | undefined,
    minRequestIntervalMs: data.minRequestIntervalMs as number | undefined,
    timeout: data.timeout as number | undefined,
    maxRedirects: data.maxRedirects as number | undefined,
    userAgent: userAgent as string | undefined,
    labEndpoints: (labEndpoints as string[] | undefined) ?? undefined,
  };
}

export function mergeConfig(base: WebsecConfig, override: WebsecConfig): WebsecConfig {
  return {
    authorizedTargets: [...base.authorizedTargets, ...override.authorizedTargets],
    maxRequests: override.maxRequests ?? base.maxRequests,
    minRequestIntervalMs: override.minRequestIntervalMs ?? base.minRequestIntervalMs,
    timeout: override.timeout ?? base.timeout,
    maxRedirects: override.maxRedirects ?? base.maxRedirects,
    userAgent: override.userAgent ?? base.userAgent,
    labEndpoints: override.labEndpoints ?? base.labEndpoints,
  };
}

function dedupeFindings(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const out: Finding[] = [];
  for (const finding of findings) {
    const key = finding.id;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(finding);
  }
  return out;
}

function summarize(checks: CheckResult[], findings: Finding[], requests: number): ScanSummary {
  let passed = 0;
  let warnings = 0;
  let failures = 0;
  let info = 0;
  for (const check of checks) {
    for (const item of check.items) {
      switch (item.status) {
        case 'passed':
          passed++;
          break;
        case 'warning':
          warnings++;
          break;
        case 'failed':
          failures++;
          break;
        case 'info':
          info++;
          break;
        default:
          break;
      }
    }
  }
  return {
    checks: checks.length,
    passed,
    warnings,
    failures,
    info,
    findings: findings.length,
    requests,
  };
}

const PASSIVE_CHECKS: Check[] = [
  redirectsCheck,
  tlsCheck,
  headersCheck,
  cookiesCheck,
  corsCheck,
  informationDisclosureCheck,
];

const SAFE_CHECKS: Check[] = [methodsCheck, formsCheck, miscCheck];

const LAB_CHECKS: Check[] = [labEndpointsCheck];

export async function scan(rawTarget: string, options: ScanOptions): Promise<ScanResult> {
  const started = performance.now();
  const target = parseTargetUrl(rawTarget);

  const config = validateConfig(options.config ?? DEFAULT_CONFIG);
  const merged = mergeConfig(DEFAULT_CONFIG, config);

  const decision = await authorizeTarget(target, options.mode, merged, options.authorized === true);
  if (!decision.authorized) {
    throw new UnauthorizedTargetError();
  }

  const isLocal = await isLocalAddress(target.hostname);

  const http = new HttpClient({
    timeoutMs: options.timeout ?? merged.timeout ?? 10000,
    maxRedirects: options.maxRedirects ?? merged.maxRedirects ?? 5,
    minRequestIntervalMs: options.minRequestIntervalMs ?? merged.minRequestIntervalMs ?? 40,
    maxRequests: options.maxRequests ?? merged.maxRequests ?? 60,
    userAgent: options.userAgent ?? merged.userAgent ?? DEFAULT_USER_AGENT,
    mode: options.mode,
  });

  const initial = await http.fetch(target);

  let httpsProbe: Awaited<ReturnType<typeof http.fetch>> | null = null;
  if (options.mode !== 'passive' && target.protocol === 'http:') {
    try {
      httpsProbe = await http.fetch(httpsVariant(target));
    } catch (err) {
      if (err instanceof RequestBudgetExceededError) {
        throw err;
      }
      httpsProbe = null;
    }
  }

  const ctx: CheckContext = {
    target,
    mode: options.mode,
    options,
    config: merged,
    http,
    initial,
    httpsProbe,
    isLocal,
  };

  const results: CheckResult[] = [];
  const checks =
    options.mode === 'passive'
      ? PASSIVE_CHECKS
      : [...PASSIVE_CHECKS, ...SAFE_CHECKS, ...(options.mode === 'lab' ? LAB_CHECKS : [])];
  for (const check of checks) {
    results.push(await check(ctx));
  }

  const allFindings = dedupeFindings(results.flatMap((r) => r.findings));
  const { score, risk } = computeScore(allFindings);
  const summary = summarize(results, allFindings, http.requests);

  return {
    version: VERSION,
    target: target.href,
    mode: options.mode,
    duration: Math.round(performance.now() - started),
    score,
    risk,
    findings: allFindings,
    checks: results,
    summary,
  };
}

export function hasRelevantFindings(result: ScanResult): boolean {
  return result.findings.some((f) => f.severity !== 'INFO');
}

export function hasAnyFindings(result: ScanResult): boolean {
  return result.findings.length > 0;
}

export function modeLabel(mode: ScanMode): string {
  switch (mode) {
    case 'passive':
      return 'Passive';
    case 'safe':
      return 'Passive + Safe Checks';
    case 'lab':
      return 'Lab (authorized environment)';
  }
}

export function worstCheckStatus(result: ScanResult): string {
  return worstStatus(result.checks.map((c) => worstStatus(c.items.map((i) => i.status))));
}
