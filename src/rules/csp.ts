import type { CheckStatus, Finding } from '../types/scanner.js';
import { makeFinding } from './registry.js';

export interface CspAnalysis {
  status: CheckStatus;
  findings: Finding[];
  directives: Map<string, string[]>;
}

export function parseCsp(value: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  for (const part of value.split(';')) {
    const trimmed = part.trim();
    if (trimmed === '') continue;
    const [name, ...rest] = trimmed.split(/\s+/);
    if (!name) continue;
    const key = name.toLowerCase();
    const values = directives.get(key) ?? [];
    values.push(...rest);
    directives.set(key, values);
  }
  return directives;
}

export function analyzeCsp(value: string | undefined): CspAnalysis {
  const base: CspAnalysis = { status: 'passed', findings: [], directives: new Map() };

  if (!value) {
    return {
      ...base,
      status: 'warning',
      findings: [makeFinding('missing-csp', 'Content-Security-Policy header is not present')],
    };
  }

  const directives = parseCsp(value);
  const findings: Finding[] = [];
  let status: CheckStatus = 'passed';

  const scriptSources = [
    ...(directives.get('script-src') ?? []),
    ...(directives.get('default-src') ?? []),
  ];

  if (scriptSources.some((s) => s.trim().toLowerCase() === "'unsafe-inline'")) {
    findings.push(
      makeFinding('weak-csp-unsafe-inline', `CSP value: "script-src ${scriptSources.join(' ')}"`),
    );
    status = 'warning';
  }

  if (scriptSources.some((s) => s.trim().toLowerCase() === "'unsafe-eval'")) {
    findings.push(
      makeFinding('weak-csp-unsafe-eval', `CSP value: "script-src ${scriptSources.join(' ')}"`),
    );
    if (status === 'passed') status = 'warning';
  }

  const weakWildcard = scriptSources.some((s) => {
    const t = s.trim().toLowerCase();
    return t === '*' || t === 'http:' || t === 'http://*';
  });
  if (weakWildcard) {
    findings.push(
      makeFinding('weak-csp-wildcard', `CSP value: "script-src ${scriptSources.join(' ')}"`),
    );
    if (status === 'passed') status = 'warning';
  }

  if (!directives.has('default-src')) {
    findings.push(
      makeFinding(
        'csp-missing-default-src',
        `CSP directives: ${[...directives.keys()].join(', ')}`,
      ),
    );
    if (status === 'passed') status = 'warning';
  }

  return { ...base, status, findings, directives };
}
