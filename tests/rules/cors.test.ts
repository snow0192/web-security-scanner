import { describe, expect, it } from 'vitest';

import { analyzeCors } from '../../src/rules/cors.js';

function base(overrides: Partial<Parameters<typeof analyzeCors>[0]> = {}) {
  return analyzeCors({
    allowOrigin: null,
    allowCredentials: null,
    allowMethods: null,
    allowHeaders: null,
    reflectedOrigin: null,
    requestedOrigin: null,
    ...overrides,
  });
}

describe('analyzeCors', () => {
  it('passes when no CORS headers are present', () => {
    const analysis = base();
    expect(analysis.findings).toEqual([]);
    expect(analysis.status).toBe('passed');
  });

  it('flags wildcard origin', () => {
    const analysis = base({ allowOrigin: '*' });
    expect(analysis.findings.map((f) => f.id)).toContain('cors-wildcard');
    expect(analysis.status).toBe('warning');
  });

  it('flags wildcard origin with credentials', () => {
    const analysis = base({ allowOrigin: '*', allowCredentials: 'true' });
    expect(analysis.findings.map((f) => f.id)).toContain('cors-wildcard-with-credentials');
    expect(analysis.status).toBe('failed');
  });

  it('flags reflected origin', () => {
    const analysis = base({
      allowOrigin: 'https://attacker.example',
      reflectedOrigin: 'https://attacker.example',
      requestedOrigin: 'https://attacker.example',
    });
    expect(analysis.findings.map((f) => f.id)).toContain('cors-reflected-origin');
    expect(analysis.status).toBe('warning');
  });

  it('flags reflected origin with credentials', () => {
    const analysis = base({
      allowOrigin: 'https://attacker.example',
      allowCredentials: 'true',
      reflectedOrigin: 'https://attacker.example',
      requestedOrigin: 'https://attacker.example',
    });
    expect(analysis.findings.map((f) => f.id)).toContain('cors-reflected-origin-credentials');
    expect(analysis.status).toBe('failed');
  });

  it('passes a fixed same-site origin without credentials', () => {
    const analysis = base({ allowOrigin: 'https://app.example.com' });
    expect(analysis.findings).toEqual([]);
  });

  it('flags external origin with credentials', () => {
    const analysis = base({ allowOrigin: 'https://partner.example.com', allowCredentials: 'true' });
    expect(analysis.findings.map((f) => f.id)).toContain('cors-credentialed-external-origin');
    expect(analysis.status).toBe('warning');
  });

  it('flags credentials without origin', () => {
    const analysis = base({ allowCredentials: 'true' });
    expect(analysis.findings.map((f) => f.id)).toContain('cors-allow-credentials-without-origin');
  });

  it('flags wildcard methods', () => {
    const analysis = base({ allowMethods: '*' });
    expect(analysis.findings.map((f) => f.id)).toContain('cors-wildcard-methods');
  });

  it('does not flag a fixed allowlist when no reflection occurs', () => {
    const analysis = base({
      allowOrigin: 'https://app.example.com',
      reflectedOrigin: null,
      requestedOrigin: 'https://attacker.example',
    });
    expect(analysis.findings).toEqual([]);
  });

  it('reports wildcard as HIGH but never CRITICAL', () => {
    const analysis = base({ allowOrigin: '*' });
    expect(analysis.findings[0]?.severity).toBe('HIGH');
  });
});
