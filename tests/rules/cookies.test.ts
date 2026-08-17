import { describe, expect, it } from 'vitest';

import { analyzeCookie, parseCookie } from '../../src/rules/cookies.js';

describe('parseCookie', () => {
  it('parses name and attributes', () => {
    const cookie = parseCookie('session=abc; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=3600');
    expect(cookie.name).toBe('session');
    expect(cookie.httpOnly).toBe(true);
    expect(cookie.secure).toBe(true);
    expect(cookie.sameSite).toBe('Lax');
    expect(cookie.path).toBe('/');
    expect(cookie.maxAge).toBe('3600');
  });

  it('parses SameSite=None', () => {
    expect(parseCookie('a=b; SameSite=None').sameSite).toBe('None');
  });

  it('parses Domain attribute', () => {
    expect(parseCookie('a=b; Domain=.example.com').domain).toBe('.example.com');
  });

  it('parses Expires attribute', () => {
    expect(parseCookie('a=b; Expires=Wed, 21 Oct 2026 07:28:00 GMT').expires).toBeTruthy();
  });

  it('handles cookies without attributes', () => {
    const cookie = parseCookie('session=abc');
    expect(cookie.name).toBe('session');
    expect(cookie.sameSite).toBeNull();
    expect(cookie.secure).toBe(false);
  });

  it('is case-insensitive for attribute names', () => {
    const cookie = parseCookie('a=b; httponly; SECURE');
    expect(cookie.httpOnly).toBe(true);
    expect(cookie.secure).toBe(true);
  });
});

describe('analyzeCookie', () => {
  it('passes a well-configured cookie', () => {
    const cookie = parseCookie('session=abc; Secure; HttpOnly; SameSite=Lax; Max-Age=3600');
    expect(analyzeCookie(cookie)).toEqual([]);
  });

  it('flags missing Secure', () => {
    const findings = analyzeCookie(parseCookie('session=abc; HttpOnly'));
    expect(findings.map((f) => f.id)).toContain('cookie-missing-secure');
  });

  it('flags missing HttpOnly', () => {
    const findings = analyzeCookie(parseCookie('session=abc; Secure'));
    expect(findings.map((f) => f.id)).toContain('cookie-missing-httponly');
  });

  it('flags missing SameSite', () => {
    const findings = analyzeCookie(parseCookie('session=abc; Secure; HttpOnly'));
    expect(findings.map((f) => f.id)).toContain('cookie-missing-samesite');
  });

  it('flags SameSite=None without Secure as HIGH', () => {
    const findings = analyzeCookie(parseCookie('session=abc; SameSite=None'));
    const finding = findings.find((f) => f.id === 'cookie-samesite-none-without-secure');
    expect(finding).toBeDefined();
    expect(finding?.severity).toBe('HIGH');
  });

  it('passes SameSite=None with Secure', () => {
    const findings = analyzeCookie(parseCookie('session=abc; SameSite=None; Secure; HttpOnly'));
    expect(findings.map((f) => f.id)).not.toContain('cookie-samesite-none-without-secure');
  });

  it('flags broad domain scope', () => {
    const findings = analyzeCookie(parseCookie('session=abc; Domain=.example.com'));
    expect(findings.map((f) => f.id)).toContain('cookie-broad-domain');
  });

  it('flags cookies without expiration as INFO', () => {
    const findings = analyzeCookie(parseCookie('session=abc; Secure; HttpOnly; SameSite=Lax'));
    const finding = findings.find((f) => f.id === 'cookie-no-expiration');
    expect(finding).toBeDefined();
    expect(finding?.severity).toBe('INFO');
  });

  it('flags __Host- prefix without Secure', () => {
    const findings = analyzeCookie(parseCookie('__Host-session=abc'));
    expect(findings.map((f) => f.id)).toContain('cookie-name-flag-mismatch');
  });

  it('masks cookie values in evidence', () => {
    const findings = analyzeCookie(parseCookie('session=topsecretvalue123'));
    for (const finding of findings) {
      expect(finding.evidence).not.toContain('topsecretvalue123');
    }
  });
});
