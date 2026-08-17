import { describe, expect, it } from 'vitest';

import { headersCheck } from '../../src/checks/headers.js';
import { contextFor } from '../helpers/context.js';

const SECURE_HEADERS = {
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'Content-Security-Policy': "default-src 'self'; script-src 'self'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=()',
  'Cache-Control': 'no-store',
};

describe('headersCheck', () => {
  it('passes a fully hardened response', async () => {
    const { ctx, server } = await contextFor('/', 'passive', {
      '/': { headers: SECURE_HEADERS, body: '<html></html>' },
    });
    ctx.initial = { ...ctx.initial, url: ctx.initial.url.replace('http://', 'https://') };
    const result = await headersCheck(ctx);
    expect(result.findings).toEqual([]);
    expect(result.items.every((i) => i.status === 'passed')).toBe(true);
    await server.close();
  });

  it('flags all missing security headers', async () => {
    const { ctx, server } = await contextFor('/', 'passive', { '/': { body: '<html></html>' } });
    const result = await headersCheck(ctx);
    const ids = result.findings.map((f) => f.id);
    expect(ids).toContain('missing-csp');
    expect(ids).toContain('missing-xcto');
    expect(ids).toContain('missing-xfo');
    expect(ids).toContain('missing-referrer-policy');
    expect(ids).toContain('missing-permissions-policy');
    await server.close();
  });

  it('does not flag missing HSTS over plain HTTP', async () => {
    const { ctx, server } = await contextFor('/', 'passive', { '/': { body: 'x' } });
    const result = await headersCheck(ctx);
    expect(result.findings.map((f) => f.id)).not.toContain('missing-hsts');
    const hstsItem = result.items.find((i) => i.label === 'Strict-Transport-Security');
    expect(hstsItem?.status).toBe('info');
    await server.close();
  });

  it('flags missing HSTS over HTTPS', async () => {
    const { ctx, server } = await contextFor('/', 'passive', {
      '/': { headers: { 'Content-Security-Policy': "default-src 'self'" }, body: 'x' },
    });
    // Force https context by faking the initial URL
    ctx.initial = { ...ctx.initial, url: ctx.initial.url.replace('http://', 'https://') };
    const result = await headersCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('missing-hsts');
    await server.close();
  });

  it('flags weak CSP with unsafe-inline', async () => {
    const { ctx, server } = await contextFor('/', 'passive', {
      '/': {
        headers: { 'Content-Security-Policy': "default-src 'self' 'unsafe-inline'" },
        body: 'x',
      },
    });
    const result = await headersCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('weak-csp-unsafe-inline');
    await server.close();
  });

  it('flags X-Content-Type-Options not set to nosniff', async () => {
    const { ctx, server } = await contextFor('/', 'passive', {
      '/': { headers: { 'X-Content-Type-Options': 'sniff' }, body: 'x' },
    });
    const result = await headersCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('xcto-not-nosniff');
    await server.close();
  });

  it('passes X-Frame-Options when CSP frame-ancestors present', async () => {
    const { ctx, server } = await contextFor('/', 'passive', {
      '/': { headers: { 'Content-Security-Policy': "frame-ancestors 'none'" }, body: 'x' },
    });
    const result = await headersCheck(ctx);
    expect(result.findings.map((f) => f.id)).not.toContain('missing-xfo');
    await server.close();
  });

  it('flags weak X-Frame-Options values', async () => {
    const { ctx, server } = await contextFor('/', 'passive', {
      '/': { headers: { 'X-Frame-Options': 'ALLOW-FROM https://evil.com' }, body: 'x' },
    });
    const result = await headersCheck(ctx);
    const xfo = result.findings.find((f) => f.id === 'missing-xfo');
    expect(xfo?.title).toContain('Weak');
    await server.close();
  });

  it('flags missing Cache-Control on pages with forms', async () => {
    const { ctx, server } = await contextFor('/', 'passive', {
      '/': { body: '<form action="/x"><input name="a"></form>' },
    });
    const result = await headersCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('missing-cache-control');
    await server.close();
  });

  it('passes Cache-Control no-store even with forms', async () => {
    const { ctx, server } = await contextFor('/', 'passive', {
      '/': { headers: { 'Cache-Control': 'no-store' }, body: '<form action="/x"></form>' },
    });
    const result = await headersCheck(ctx);
    expect(result.findings.map((f) => f.id)).not.toContain('missing-cache-control');
    await server.close();
  });

  it('flags missing Cache-Control on pages with password fields', async () => {
    const { ctx, server } = await contextFor('/', 'passive', {
      '/': { body: '<input type="password" name="pw">' },
    });
    const result = await headersCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('missing-cache-control');
    await server.close();
  });

  it('reports severity MEDIUM for missing CSP', async () => {
    const { ctx, server } = await contextFor('/', 'passive', { '/': { body: 'x' } });
    const result = await headersCheck(ctx);
    const finding = result.findings.find((f) => f.id === 'missing-csp');
    expect(finding?.severity).toBe('MEDIUM');
    await server.close();
  });

  it('reports severity LOW for missing XCTO', async () => {
    const { ctx, server } = await contextFor('/', 'passive', { '/': { body: 'x' } });
    const result = await headersCheck(ctx);
    const finding = result.findings.find((f) => f.id === 'missing-xcto');
    expect(finding?.severity).toBe('LOW');
    await server.close();
  });
});
