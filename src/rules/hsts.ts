import type { CheckStatus, Finding } from '../types/scanner.js';
import { makeFinding } from './registry.js';

export interface HstsAnalysis {
  status: CheckStatus;
  findings: Finding[];
  maxAge: number | null;
  includeSubDomains: boolean;
  preload: boolean;
}

const MIN_STRONG_AGE = 31536000;
const MIN_WEAK_AGE = 15552000;

export function analyzeHsts(value: string | undefined, overHttps: boolean): HstsAnalysis {
  const base: HstsAnalysis = {
    status: 'passed',
    findings: [],
    maxAge: null,
    includeSubDomains: false,
    preload: false,
  };

  if (!overHttps) {
    base.status = 'info';
    base.findings = [];
    return base;
  }

  if (!value) {
    return {
      ...base,
      status: 'warning',
      findings: [makeFinding('missing-hsts', 'Strict-Transport-Security header is not present')],
    };
  }

  const directives = new Map<string, string>();
  for (const part of value.split(';')) {
    const [key, val] = part
      .trim()
      .toLowerCase()
      .split(/\s*=\s*(.*)/s);
    if (key) directives.set(key.toLowerCase(), val ?? '');
  }

  const maxAgeRaw = directives.get('max-age');
  const maxAge = maxAgeRaw ? Number.parseInt(maxAgeRaw, 10) : null;
  const includeSubDomains = directives.has('includesubdomains');
  const preload = directives.has('preload');

  const findings: Finding[] = [];
  let status: CheckStatus = 'passed';

  if (maxAge === null || Number.isNaN(maxAge) || maxAge < 0) {
    findings.push(
      makeFinding('weak-hsts', `HSTS value: "${value}"`, {
        title: 'Invalid HSTS max-age',
      }),
    );
    status = 'warning';
  } else if (maxAge < MIN_WEAK_AGE) {
    findings.push(
      makeFinding(
        'weak-hsts',
        `HSTS max-age is ${maxAge} seconds (recommended >= ${MIN_STRONG_AGE})`,
      ),
    );
    status = 'warning';
  } else if (maxAge < MIN_STRONG_AGE) {
    findings.push(
      makeFinding(
        'weak-hsts',
        `HSTS max-age is ${maxAge} seconds (recommended >= ${MIN_STRONG_AGE})`,
      ),
    );
    status = 'warning';
  }

  if (!includeSubDomains) {
    findings.push(
      makeFinding('hsts-no-includesubdomains', 'HSTS value: "max-age only, no includeSubDomains"'),
    );
    status = status === 'passed' ? 'warning' : status;
  }

  return { ...base, status, findings, maxAge, includeSubDomains, preload };
}
