import { describe, expect, it } from 'vitest';

import { RULES, makeFinding, ruleList, ruleMeta } from '../../src/rules/registry.js';

describe('rule registry', () => {
  it('contains all required rule ids', () => {
    const ids = Object.keys(RULES);
    for (const required of [
      'missing-csp',
      'missing-hsts',
      'weak-hsts',
      'missing-xcto',
      'missing-xfo',
      'missing-referrer-policy',
      'missing-permissions-policy',
      'cookie-missing-secure',
      'cookie-missing-httponly',
      'cors-wildcard',
      'cors-reflected-origin-credentials',
      'server-header-disclosure',
      'server-version-disclosure',
      'framework-disclosure',
      'verbose-error-stack-trace',
      'trace-enabled',
      'directory-listing-enabled',
      'certificate-expired',
    ]) {
      expect(ids).toContain(required);
    }
  });

  it('every rule has a complete shape', () => {
    for (const rule of Object.values(RULES)) {
      expect(rule.id).toBeTruthy();
      expect(rule.title).toBeTruthy();
      expect(rule.description).toBeTruthy();
      expect(rule.recommendation).toBeTruthy();
      expect(rule.confidence).toBeGreaterThanOrEqual(0);
      expect(rule.confidence).toBeLessThanOrEqual(100);
    }
  });

  it('ruleMeta returns metadata', () => {
    const meta = ruleMeta('missing-csp');
    expect(meta.severity).toBe('MEDIUM');
    expect(meta.category).toBe('headers');
  });

  it('ruleMeta throws for unknown ids', () => {
    expect(() => ruleMeta('nope')).toThrow();
  });

  it('makeFinding builds a complete finding', () => {
    const finding = makeFinding('missing-csp', 'evidence here');
    expect(finding.id).toBe('missing-csp');
    expect(finding.evidence).toBe('evidence here');
    expect(finding.severity).toBe('MEDIUM');
    expect(finding.recommendation).toBeTruthy();
  });

  it('makeFinding applies overrides', () => {
    const finding = makeFinding('https-not-enabled', 'x', { severity: 'INFO' });
    expect(finding.severity).toBe('INFO');
  });

  it('makeFinding defaults empty evidence', () => {
    const finding = makeFinding('missing-csp', '');
    expect(finding.evidence).not.toBe('');
  });

  it('ruleList is sorted by severity', () => {
    const list = ruleList();
    const order: Record<string, number> = { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
    for (let i = 1; i < list.length; i++) {
      const prev = list[i - 1];
      const curr = list[i];
      expect(order[curr?.severity ?? 'INFO']).toBeLessThanOrEqual(order[prev?.severity ?? 'INFO']);
    }
  });

  it('contains at least 45 rules', () => {
    expect(Object.keys(RULES).length).toBeGreaterThanOrEqual(45);
  });
});
