import { describe, expect, it } from 'vitest';

import { labEndpointsCheck, LAB_ENDPOINT_PATHS } from '../../src/checks/lab.js';
import { contextFor } from '../helpers/context.js';

describe('labEndpointsCheck', () => {
  it('skips when mode is not lab', async () => {
    const { ctx, server } = await contextFor('/', 'safe', { '/': { body: 'x' } });
    const result = await labEndpointsCheck(ctx);
    expect(result.findings).toEqual([]);
    expect(result.items[0]?.status).toBe('skipped');
    await server.close();
  });

  it('skips when target is not at origin root', async () => {
    const { ctx, server } = await contextFor('/secure', 'lab', { '/secure': { body: 'x' } });
    const result = await labEndpointsCheck(ctx);
    expect(result.items[0]?.status).toBe('skipped');
    await server.close();
  });

  it('probes the fixed endpoint list at origin root', async () => {
    const { ctx, server } = await contextFor('/', 'lab', {
      '/': { body: 'x' },
      '*': { body: 'ok' },
    });
    const result = await labEndpointsCheck(ctx);
    const probed = server.requests.map((r) => r.url);
    for (const path of LAB_ENDPOINT_PATHS) {
      expect(probed).toContain(path);
    }
    expect(result.items.length).toBe(LAB_ENDPOINT_PATHS.length);
    await server.close();
  });

  it('aggregates findings from insecure endpoints', async () => {
    const { ctx, server } = await contextFor('/', 'lab', {
      '/': { body: 'x' },
      '/headers': {
        headers: { Server: 'nginx/1.24.0', 'X-Powered-By': 'Express/4.18.2' },
        body: 'x',
      },
      '/cookies': { headers: { 'Set-Cookie': 'session=abc; Path=/' }, body: 'x' },
      '/cors': {
        headers: {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Credentials': 'true',
        },
        body: 'x',
      },
      '/error': { status: 500, body: 'Error: boom\n    at x (C:\\apps\\app\\a.js:1:1)' },
      '*': { body: 'ok' },
    });
    const result = await labEndpointsCheck(ctx);
    const ids = result.findings.map((f) => f.id);
    expect(ids).toContain('server-version-disclosure');
    expect(ids).toContain('framework-disclosure');
    expect(ids).toContain('cookie-missing-secure');
    expect(ids).toContain('cors-wildcard-with-credentials');
    expect(ids).toContain('verbose-error-stack-trace');
    await server.close();
  });

  it('tags evidence with the endpoint path', async () => {
    const { ctx, server } = await contextFor('/', 'lab', {
      '/': { body: 'x' },
      '/info': { headers: { Server: 'apache/2.4.41' }, body: 'x' },
      '*': { body: 'ok' },
    });
    const result = await labEndpointsCheck(ctx);
    const finding = result.findings.find((f) => f.id === 'server-version-disclosure');
    expect(finding?.evidence).toContain('[/info]');
    await server.close();
  });

  it('marks clean endpoints as passed', async () => {
    const { ctx, server } = await contextFor('/', 'lab', {
      '/': { body: 'x' },
      '/secure': {
        headers: {
          'Content-Security-Policy': "default-src 'self'",
          'X-Content-Type-Options': 'nosniff',
          'X-Frame-Options': 'DENY',
          'Referrer-Policy': 'strict-origin-when-cross-origin',
          'Permissions-Policy': 'camera=()',
        },
        body: 'x',
      },
      '*': { body: 'ok' },
    });
    const result = await labEndpointsCheck(ctx);
    const item = result.items.find((i) => i.label === '/secure');
    expect(item?.status).toBe('passed');
    await server.close();
  });

  it('uses the configured labEndpoints list', async () => {
    const { ctx, server } = await contextFor('/', 'lab', {
      '/': { body: 'x' },
      '*': { body: 'ok' },
    });
    ctx.config.labEndpoints = ['/custom'];
    await labEndpointsCheck(ctx);
    expect(server.requests.some((r) => r.url === '/custom')).toBe(true);
    await server.close();
  });
});
