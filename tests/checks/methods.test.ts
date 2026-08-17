import { describe, expect, it } from 'vitest';

import { methodsCheck } from '../../src/checks/methods.js';
import { contextFor } from '../helpers/context.js';

describe('methodsCheck', () => {
  it('skips everything in passive mode', async () => {
    const { ctx, server } = await contextFor('/', 'passive', { '/': { body: 'x' } });
    const result = await methodsCheck(ctx);
    expect(result.findings).toEqual([]);
    expect(result.items[0]?.status).toBe('skipped');
    await server.close();
  });

  it('passes when only safe methods are allowed', async () => {
    const { ctx, server } = await contextFor('/', 'safe', {
      '/': (req) => {
        if (req.method === 'OPTIONS') {
          return { status: 204, headers: { Allow: 'GET, HEAD, OPTIONS' }, body: '' };
        }
        return { body: 'x' };
      },
    });
    const result = await methodsCheck(ctx);
    expect(result.findings).toEqual([]);
    const item = result.items.find((i) => i.label === 'Allowed methods');
    expect(item?.status).toBe('passed');
    await server.close();
  });

  it('flags dangerous methods advertised in Allow', async () => {
    const { ctx, server } = await contextFor('/', 'safe', {
      '/': (req) => {
        if (req.method === 'OPTIONS') {
          return {
            status: 204,
            headers: { Allow: 'GET, HEAD, OPTIONS, TRACE, PUT, DELETE' },
            body: '',
          };
        }
        return { body: 'x' };
      },
    });
    const result = await methodsCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('unsafe-methods-allowed');
    await server.close();
  });

  it('reports OPTIONS rejection as info', async () => {
    const { ctx, server } = await contextFor('/', 'safe', {
      '/': (req) => (req.method === 'OPTIONS' ? { status: 405, body: '' } : { body: 'x' }),
    });
    const result = await methodsCheck(ctx);
    const item = result.items.find((i) => i.label === 'OPTIONS');
    expect(item?.status).toBe('info');
    await server.close();
  });

  it('does not send TRACE outside lab mode', async () => {
    const { ctx, server } = await contextFor('/', 'safe', {
      '/': (req) => {
        if (req.method === 'OPTIONS') {
          return { status: 204, headers: { Allow: 'GET, HEAD, OPTIONS, TRACE' }, body: '' };
        }
        if (req.method === 'TRACE') {
          return { status: 200, body: 'TRACE echoed' };
        }
        return { body: 'x' };
      },
    });
    await methodsCheck(ctx);
    expect(server.requests.some((r) => r.method === 'TRACE')).toBe(false);
    await server.close();
  });

  it('detects an echoing TRACE method in lab mode', async () => {
    const { ctx, server } = await contextFor('/', 'lab', {
      '/': (req) => {
        if (req.method === 'OPTIONS') {
          return { status: 204, headers: { Allow: 'GET, HEAD, OPTIONS, TRACE, PUT' }, body: '' };
        }
        if (req.method === 'TRACE') {
          return { status: 200, body: `TRACE / HTTP/1.1\r\nX-Websec-Probe: 1` };
        }
        if (req.method === 'PUT') {
          return { status: 201, body: 'created' };
        }
        return { body: 'x' };
      },
    });
    const result = await methodsCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('trace-enabled');
    const item = result.items.find((i) => i.label === 'TRACE');
    expect(item?.status).toBe('failed');
    await server.close();
  });

  it('detects TRACE accepted without echo', async () => {
    const { ctx, server } = await contextFor('/', 'lab', {
      '/': (req) => {
        if (req.method === 'OPTIONS') {
          return { status: 204, headers: { Allow: 'GET, HEAD, OPTIONS, TRACE' }, body: '' };
        }
        if (req.method === 'TRACE') {
          return { status: 200, body: 'ok' };
        }
        return { body: 'x' };
      },
    });
    const result = await methodsCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('trace-enabled');
    await server.close();
  });

  it('detects PUT acceptance in lab mode', async () => {
    const { ctx, server } = await contextFor('/', 'lab', {
      '/': (req) => {
        if (req.method === 'OPTIONS') {
          return { status: 204, headers: { Allow: 'GET, HEAD, OPTIONS, PUT' }, body: '' };
        }
        if (req.method === 'PUT') {
          return { status: 201, body: 'created' };
        }
        return { body: 'x' };
      },
    });
    const result = await methodsCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('put-enabled');
    await server.close();
  });

  it('passes when PUT is rejected', async () => {
    const { ctx, server } = await contextFor('/', 'lab', {
      '/': (req) => {
        if (req.method === 'OPTIONS') {
          return { status: 204, headers: { Allow: 'GET, HEAD, OPTIONS, PUT' }, body: '' };
        }
        if (req.method === 'PUT') {
          return { status: 405, body: '' };
        }
        return { body: 'x' };
      },
    });
    const result = await methodsCheck(ctx);
    expect(result.findings.map((f) => f.id)).not.toContain('put-enabled');
    await server.close();
  });

  it('never sends destructive methods', async () => {
    const { ctx, server } = await contextFor('/', 'lab', { '/': { body: 'x' } });
    await methodsCheck(ctx);
    const methods = server.requests.map((r) => r.method);
    expect(methods).not.toContain('DELETE');
    expect(methods).not.toContain('PATCH');
    expect(methods).not.toContain('POST');
    await server.close();
  });
});
