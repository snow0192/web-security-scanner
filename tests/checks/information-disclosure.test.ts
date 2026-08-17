import { describe, expect, it } from 'vitest';

import { informationDisclosureCheck } from '../../src/checks/information-disclosure.js';
import { contextFor } from '../helpers/context.js';

describe('informationDisclosureCheck', () => {
  it('passes when no disclosure headers exist', async () => {
    const { ctx, server } = await contextFor('/', 'passive', { '/': { body: 'x' } });
    const result = await informationDisclosureCheck(ctx);
    expect(result.findings).toEqual([]);
    const serverItem = result.items.find((i) => i.label === 'Server header');
    expect(serverItem?.status).toBe('passed');
    await server.close();
  });

  it('flags the Server header', async () => {
    const { ctx, server } = await contextFor('/', 'passive', {
      '/': { headers: { Server: 'nginx' }, body: 'x' },
    });
    const result = await informationDisclosureCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('server-header-disclosure');
    await server.close();
  });

  it('flags Server version disclosure', async () => {
    const { ctx, server } = await contextFor('/', 'passive', {
      '/': { headers: { Server: 'nginx/1.24.0' }, body: 'x' },
    });
    const result = await informationDisclosureCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('server-version-disclosure');
    await server.close();
  });

  it('flags X-Powered-By', async () => {
    const { ctx, server } = await contextFor('/', 'passive', {
      '/': { headers: { 'X-Powered-By': 'Express/4.18.2' }, body: 'x' },
    });
    const result = await informationDisclosureCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('framework-disclosure');
    await server.close();
  });

  it('skips the error probe in passive mode', async () => {
    const { ctx, server } = await contextFor('/', 'passive', { '/': { body: 'x' } });
    const before = server.requests.length;
    await informationDisclosureCheck(ctx);
    expect(server.requests.length).toBe(before);
    await server.close();
  });

  it('detects stack traces in 404 responses', async () => {
    const { ctx, server } = await contextFor('/', 'safe', {
      '/': { body: 'x' },
      '*': {
        status: 404,
        body: 'Error: boom\n    at handler (C:\\apps\\app\\server.js:12:3)',
      },
    });
    const result = await informationDisclosureCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('verbose-error-stack-trace');
    const item = result.items.find((i) => i.label === 'Error verbosity');
    expect(item?.status).toBe('failed');
    await server.close();
  });

  it('detects database details in 404 responses', async () => {
    const { ctx, server } = await contextFor('/', 'safe', {
      '/': { body: 'x' },
      '*': { status: 404, body: 'SQLSTATE[42S02]: Base table not found' },
    });
    const result = await informationDisclosureCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('verbose-error-db-details');
    await server.close();
  });

  it('detects internal paths in 404 responses', async () => {
    const { ctx, server } = await contextFor('/', 'safe', {
      '/': { body: 'x' },
      '*': { status: 404, body: '/var/www/html/app/src/handler.php missing' },
    });
    const result = await informationDisclosureCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('verbose-error-internal-path');
    await server.close();
  });

  it('passes clean 404 responses', async () => {
    const { ctx, server } = await contextFor('/', 'safe', {
      '/': { body: 'x' },
      '*': { status: 404, body: '<h1>Not Found</h1>' },
    });
    const result = await informationDisclosureCheck(ctx);
    expect(result.findings.map((f) => f.id)).not.toContain('verbose-error-stack-trace');
    const item = result.items.find((i) => i.label === 'Error verbosity');
    expect(item?.status).toBe('passed');
    await server.close();
  });

  it('flags the debug endpoint in lab mode at origin root', async () => {
    const { ctx, server } = await contextFor('/', 'lab', {
      '/': { body: 'x' },
      '/debug': { body: 'NODE_ENV=development' },
    });
    const result = await informationDisclosureCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('debug-endpoint-exposed');
    await server.close();
  });

  it('does not probe the debug endpoint for non-root targets', async () => {
    const { ctx, server } = await contextFor('/secure', 'lab', {
      '/secure': { body: 'x' },
      '/debug': { body: 'NODE_ENV=development' },
    });
    const result = await informationDisclosureCheck(ctx);
    expect(result.findings.map((f) => f.id)).not.toContain('debug-endpoint-exposed');
    await server.close();
  });
});
