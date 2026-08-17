import { describe, expect, it } from 'vitest';

import { analyzeHsts } from '../../src/rules/hsts.js';

describe('analyzeHsts', () => {
  it('flags missing HSTS over HTTPS', () => {
    const analysis = analyzeHsts(undefined, true);
    expect(analysis.findings.map((f) => f.id)).toContain('missing-hsts');
    expect(analysis.status).toBe('warning');
  });

  it('does not flag missing HSTS over HTTP', () => {
    const analysis = analyzeHsts(undefined, false);
    expect(analysis.findings).toEqual([]);
    expect(analysis.status).toBe('info');
  });

  it('passes a strong HSTS policy', () => {
    const analysis = analyzeHsts('max-age=31536000; includeSubDomains', true);
    expect(analysis.findings).toEqual([]);
    expect(analysis.status).toBe('passed');
    expect(analysis.maxAge).toBe(31536000);
    expect(analysis.includeSubDomains).toBe(true);
  });

  it('flags short max-age', () => {
    const analysis = analyzeHsts('max-age=3600', true);
    expect(analysis.findings.map((f) => f.id)).toContain('weak-hsts');
    expect(analysis.status).toBe('warning');
  });

  it('flags max-age between 180 days and 1 year', () => {
    const analysis = analyzeHsts('max-age=20000000', true);
    expect(analysis.findings.map((f) => f.id)).toContain('weak-hsts');
  });

  it('flags missing includeSubDomains', () => {
    const analysis = analyzeHsts('max-age=31536000', true);
    expect(analysis.findings.map((f) => f.id)).toContain('hsts-no-includesubdomains');
    expect(analysis.status).toBe('warning');
  });

  it('accepts preload directive', () => {
    const analysis = analyzeHsts('max-age=31536000; includeSubDomains; preload', true);
    expect(analysis.preload).toBe(true);
    expect(analysis.findings).toEqual([]);
  });

  it('flags invalid max-age', () => {
    const analysis = analyzeHsts('max-age=abc', true);
    expect(analysis.findings.map((f) => f.id)).toContain('weak-hsts');
  });

  it('handles case-insensitive directives', () => {
    const analysis = analyzeHsts('Max-Age=31536000; IncludeSubDomains', true);
    expect(analysis.findings).toEqual([]);
  });

  it('handles malformed values without crashing', () => {
    const analysis = analyzeHsts(';;;', true);
    expect(analysis.maxAge).toBeNull();
  });
});
