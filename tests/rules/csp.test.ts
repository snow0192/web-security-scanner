import { describe, expect, it } from 'vitest';

import { analyzeCsp, parseCsp } from '../../src/rules/csp.js';

describe('parseCsp', () => {
  it('parses directives and sources', () => {
    const directives = parseCsp("default-src 'self'; script-src 'self' https://cdn.example.com");
    expect(directives.get('default-src')).toEqual(["'self'"]);
    expect(directives.get('script-src')).toEqual(["'self'", 'https://cdn.example.com']);
  });

  it('handles empty values', () => {
    const directives = parseCsp('default-src');
    expect(directives.get('default-src')).toEqual([]);
  });

  it('handles multiple directives of the same name', () => {
    const directives = parseCsp("script-src 'self'; script-src 'unsafe-inline'");
    expect(directives.get('script-src')).toEqual(["'self'", "'unsafe-inline'"]);
  });
});

describe('analyzeCsp', () => {
  it('flags a missing CSP', () => {
    const analysis = analyzeCsp(undefined);
    expect(analysis.findings.map((f) => f.id)).toContain('missing-csp');
    expect(analysis.status).toBe('warning');
  });

  it('passes a strict CSP', () => {
    const analysis = analyzeCsp(
      "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'",
    );
    expect(analysis.findings).toEqual([]);
    expect(analysis.status).toBe('passed');
  });

  it('flags unsafe-inline in script-src', () => {
    const analysis = analyzeCsp("default-src 'self'; script-src 'self' 'unsafe-inline'");
    expect(analysis.findings.map((f) => f.id)).toContain('weak-csp-unsafe-inline');
  });

  it('flags unsafe-inline via default-src', () => {
    const analysis = analyzeCsp("default-src 'self' 'unsafe-inline'");
    expect(analysis.findings.map((f) => f.id)).toContain('weak-csp-unsafe-inline');
  });

  it('flags unsafe-eval', () => {
    const analysis = analyzeCsp("default-src 'self'; script-src 'self' 'unsafe-eval'");
    expect(analysis.findings.map((f) => f.id)).toContain('weak-csp-unsafe-eval');
  });

  it('flags wildcard script sources', () => {
    const analysis = analyzeCsp("default-src 'self'; script-src *");
    expect(analysis.findings.map((f) => f.id)).toContain('weak-csp-wildcard');
  });

  it('flags http script sources', () => {
    const analysis = analyzeCsp("default-src 'self'; script-src http: https:");
    expect(analysis.findings.map((f) => f.id)).toContain('weak-csp-wildcard');
  });

  it('flags missing default-src', () => {
    const analysis = analyzeCsp("script-src 'self'");
    expect(analysis.findings.map((f) => f.id)).toContain('csp-missing-default-src');
  });

  it('does not flag wildcard in img-src', () => {
    const analysis = analyzeCsp("default-src 'self'; img-src *");
    expect(analysis.findings.map((f) => f.id)).not.toContain('weak-csp-wildcard');
  });

  it('does not flag blob: or data: sources', () => {
    const analysis = analyzeCsp("default-src 'self'; img-src data: blob:");
    expect(analysis.findings).toEqual([]);
  });

  it('reports findings with severity and confidence', () => {
    const analysis = analyzeCsp(undefined);
    const finding = analysis.findings[0];
    expect(finding).toBeDefined();
    expect(finding?.severity).toBe('MEDIUM');
    expect(finding?.confidence).toBeGreaterThan(0);
    expect(finding?.recommendation).toBeTruthy();
  });
});
