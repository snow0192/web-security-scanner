import { describe, expect, it } from 'vitest';

import { ConfigError, UnauthorizedTargetError } from '../../src/utils/errors.js';
import { scan, validateConfig, hasRelevantFindings, modeLabel } from '../../src/scanner/scanner.js';
import { scanOptions } from '../helpers/scan.js';
import { startRoutesServer } from '../helpers/server.js';

describe('scan', () => {
  it('produces a complete result for a clean target', async () => {
    const server = await startRoutesServer({
      '/': {
        headers: {
          'Content-Security-Policy': "default-src 'self'",
          'X-Content-Type-Options': 'nosniff',
          'X-Frame-Options': 'DENY',
          'Referrer-Policy': 'strict-origin-when-cross-origin',
          'Permissions-Policy': 'camera=()',
          'Cache-Control': 'no-store',
        },
        body: '<html></html>',
      },
      '*': { status: 404, body: 'nope' },
    });
    const result = await scan(server.url, scanOptions({ mode: 'safe' }));
    expect(result.version).toBeTruthy();
    expect(new URL(result.target).href).toBe(new URL(server.url).href);
    expect(result.mode).toBe('safe');
    expect(result.duration).toBeGreaterThanOrEqual(0);
    expect(result.score).toBeGreaterThanOrEqual(0);
    expect(result.score).toBeLessThanOrEqual(100);
    expect(result.checks.length).toBeGreaterThan(0);
    expect(hasRelevantFindings(result)).toBe(false);
    await server.close();
  });

  it('runs fewer checks in passive mode', async () => {
    const server = await startRoutesServer({ '/': { body: 'x' }, '*': { status: 404, body: '' } });
    const passive = await scan(server.url, scanOptions({ mode: 'passive' }));
    const safe = await scan(server.url, scanOptions({ mode: 'safe' }));
    expect(passive.checks.length).toBeLessThan(safe.checks.length);
    await server.close();
  });

  it('does not probe HTTPS in passive mode', async () => {
    const server = await startRoutesServer({ '/': { body: 'x' } });
    const result = await scan(server.url, scanOptions({ mode: 'passive' }));
    expect(result.summary.requests).toBe(1);
    await server.close();
  });

  it('probes HTTPS in safe mode', async () => {
    const server = await startRoutesServer({ '/': { body: 'x' } });
    const result = await scan(server.url, scanOptions({ mode: 'safe' }));
    expect(result.summary.requests).toBeGreaterThan(1);
    await server.close();
  });

  it('runs lab checks in lab mode', async () => {
    const server = await startRoutesServer({ '/': { body: 'x' }, '*': { body: 'ok' } });
    const result = await scan(server.url, scanOptions({ mode: 'lab' }));
    expect(result.checks.some((c) => c.id === 'lab-endpoints')).toBe(true);
    await server.close();
  });

  it('does not run lab checks in safe mode', async () => {
    const server = await startRoutesServer({ '/': { body: 'x' } });
    const result = await scan(server.url, scanOptions({ mode: 'safe' }));
    expect(result.checks.some((c) => c.id === 'lab-endpoints')).toBe(false);
    await server.close();
  });

  it('throws UnauthorizedTargetError for public targets', async () => {
    await expect(scan('https://example.com/', scanOptions({ mode: 'safe' }))).rejects.toThrow(
      UnauthorizedTargetError,
    );
  });

  it('allows public targets with the authorized flag', async () => {
    // The hostname is not local; only the flag authorizes it. The request itself
    // must then fail with a connection error, never an authorization error.
    const error = await scan(
      'http://websec-fixture.test:1/',
      scanOptions({ mode: 'safe', authorized: true, timeout: 500 }),
    ).catch((err) => err);
    expect(error).not.toBeInstanceOf(UnauthorizedTargetError);
  });

  it('respects the allowlist from config', async () => {
    const error = await scan(
      'http://websec-fixture.test:1/',
      scanOptions({
        mode: 'safe',
        config: {
          authorizedTargets: ['websec-fixture.test'],
          timeout: 500,
          maxRedirects: 1,
          maxRequests: 10,
          minRequestIntervalMs: 0,
        },
      }),
    ).catch((err) => err);
    expect(error).not.toBeInstanceOf(UnauthorizedTargetError);
  });

  it('denies a host that is not allowlisted', async () => {
    await expect(
      scan('http://websec-fixture.test:1/', scanOptions({ mode: 'safe', timeout: 500 })),
    ).rejects.toThrow(UnauthorizedTargetError);
  });

  it('honors the request budget from config', async () => {
    const server = await startRoutesServer({ '/': { body: 'x' } });
    await expect(
      scan(server.url, scanOptions({ mode: 'safe', maxRequests: 1, minRequestIntervalMs: 0 })),
    ).rejects.toThrow(/budget/i);
    await server.close();
  });

  it('honors maxRedirects from options', async () => {
    const server = await startRoutesServer({
      '/': { status: 302, headers: { Location: '/a' }, body: '' },
      '/a': { status: 302, headers: { Location: '/b' }, body: '' },
      '/b': { status: 302, headers: { Location: '/a' }, body: '' },
    });
    const result = await scan(server.url, scanOptions({ mode: 'passive', maxRedirects: 2 }));
    expect(result.findings.map((f) => f.id)).toContain('redirect-loop');
    await server.close();
  });

  it('deduplicates findings by id', async () => {
    const server = await startRoutesServer({
      '/': {
        headers: { 'X-Powered-By': 'Express/4.18.2', Server: 'nginx/1.24.0' },
        body: '<form action="/x"></form>',
      },
    });
    const result = await scan(server.url, scanOptions({ mode: 'safe' }));
    const ids = result.findings.map((f) => f.id);
    expect(new Set(ids).size).toBe(ids.length);
    await server.close();
  });

  it('reports request counts in the summary', async () => {
    const server = await startRoutesServer({ '/': { body: 'x' }, '*': { status: 404, body: '' } });
    const result = await scan(server.url, scanOptions({ mode: 'passive' }));
    expect(result.summary.requests).toBe(1);
    await server.close();
  });
});

describe('validateConfig', () => {
  it('accepts a valid config', () => {
    const config = validateConfig({ authorizedTargets: ['example.test'], timeout: 5000 });
    expect(config.authorizedTargets).toEqual(['example.test']);
    expect(config.timeout).toBe(5000);
  });

  it('rejects non-object configs', () => {
    expect(() => validateConfig(null)).toThrow(ConfigError);
    expect(() => validateConfig('x')).toThrow(ConfigError);
  });

  it('rejects non-array authorizedTargets', () => {
    expect(() => validateConfig({ authorizedTargets: 'example.test' })).toThrow(ConfigError);
  });

  it('rejects non-string allowlist entries', () => {
    expect(() => validateConfig({ authorizedTargets: [1] })).toThrow(ConfigError);
  });

  it('rejects negative timeouts', () => {
    expect(() => validateConfig({ timeout: -1 })).toThrow(ConfigError);
  });

  it('rejects non-numeric maxRequests', () => {
    expect(() => validateConfig({ maxRequests: 'many' })).toThrow(ConfigError);
  });
});

describe('modeLabel', () => {
  it('labels all modes', () => {
    expect(modeLabel('passive')).toBe('Passive');
    expect(modeLabel('safe')).toBe('Passive + Safe Checks');
    expect(modeLabel('lab')).toBe('Lab (authorized environment)');
  });
});
