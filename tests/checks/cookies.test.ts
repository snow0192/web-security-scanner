import { describe, expect, it } from 'vitest';

import { cookiesCheck } from '../../src/checks/cookies.js';
import { contextFor } from '../helpers/context.js';

describe('cookiesCheck', () => {
  it('reports info when no cookies are set', async () => {
    const { ctx, server } = await contextFor('/', 'passive', { '/': { body: 'x' } });
    const result = await cookiesCheck(ctx);
    expect(result.findings).toEqual([]);
    expect(result.items[0]?.status).toBe('info');
    await server.close();
  });

  it('passes secure cookies', async () => {
    const { ctx, server } = await contextFor('/', 'passive', {
      '/': {
        headers: { 'Set-Cookie': 'session=abc; Secure; HttpOnly; SameSite=Lax; Max-Age=3600' },
        body: 'x',
      },
    });
    const result = await cookiesCheck(ctx);
    expect(result.findings).toEqual([]);
    expect(result.items.every((i) => i.status === 'passed' || i.status === 'info')).toBe(true);
    await server.close();
  });

  it('flags insecure cookies', async () => {
    const { ctx, server } = await contextFor('/', 'passive', {
      '/': { headers: { 'Set-Cookie': 'session=abc; Path=/' }, body: 'x' },
    });
    const result = await cookiesCheck(ctx);
    const ids = result.findings.map((f) => f.id);
    expect(ids).toContain('cookie-missing-secure');
    expect(ids).toContain('cookie-missing-httponly');
    expect(ids).toContain('cookie-missing-samesite');
    await server.close();
  });

  it('flags SameSite=None without Secure as HIGH', async () => {
    const { ctx, server } = await contextFor('/', 'passive', {
      '/': { headers: { 'Set-Cookie': 'a=b; SameSite=None' }, body: 'x' },
    });
    const result = await cookiesCheck(ctx);
    const finding = result.findings.find((f) => f.id === 'cookie-samesite-none-without-secure');
    expect(finding?.severity).toBe('HIGH');
    await server.close();
  });

  it('handles multiple cookies', async () => {
    const { ctx, server } = await contextFor('/', 'passive', {
      '/': {
        headers: {
          'Set-Cookie': ['good=1; Secure; HttpOnly; SameSite=Lax; Max-Age=3600', 'bad=2; Path=/'],
        },
        body: 'x',
      },
    });
    const result = await cookiesCheck(ctx);
    const badFindings = result.findings.filter((f) => f.evidence.includes('bad=********'));
    expect(badFindings.length).toBeGreaterThan(0);
    await server.close();
  });

  it('collects cookies from redirect hops', async () => {
    const { ctx, server } = await contextFor('/start', 'passive', {
      '/start': {
        status: 302,
        headers: { Location: '/end', 'Set-Cookie': 'hop=1; Secure; HttpOnly; SameSite=Lax' },
        body: '',
      },
      '/end': {
        headers: { 'Set-Cookie': 'final=2; Path=/' },
        body: 'x',
      },
    });
    const result = await cookiesCheck(ctx);
    const names = result.findings.map((f) => f.evidence);
    expect(names.some((e) => e.includes('final=********'))).toBe(true);
    await server.close();
  });

  it('never exposes raw cookie values', async () => {
    const { ctx, server } = await contextFor('/', 'passive', {
      '/': { headers: { 'Set-Cookie': 'token=SUPER-SECRET-VALUE; Path=/' }, body: 'x' },
    });
    const result = await cookiesCheck(ctx);
    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain('SUPER-SECRET-VALUE');
    for (const item of result.items) {
      expect(item.label).not.toContain('SUPER-SECRET-VALUE');
    }
    await server.close();
  });

  it('flags broad Domain attribute', async () => {
    const { ctx, server } = await contextFor('/', 'passive', {
      '/': { headers: { 'Set-Cookie': 'a=b; Domain=.example.com' }, body: 'x' },
    });
    const result = await cookiesCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('cookie-broad-domain');
    await server.close();
  });

  it('marks cookie items as warning when insecure', async () => {
    const { ctx, server } = await contextFor('/', 'passive', {
      '/': { headers: { 'Set-Cookie': 'a=b' }, body: 'x' },
    });
    const result = await cookiesCheck(ctx);
    const secureItem = result.items.find((i) => i.label === 'Secure');
    expect(secureItem?.status).toBe('warning');
    await server.close();
  });
});
