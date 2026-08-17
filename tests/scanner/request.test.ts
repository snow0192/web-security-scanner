import { describe, expect, it } from 'vitest';

import { ScanError, TimeoutError } from '../../src/utils/errors.js';
import { HttpClient } from '../../src/scanner/request.js';
import { startServer } from '../helpers/server.js';

function client(overrides: Partial<Parameters<typeof HttpClient>[0]> = {}): HttpClient {
  return new HttpClient({
    timeoutMs: 5000,
    maxRedirects: 5,
    minRequestIntervalMs: 0,
    maxRequests: 100,
    userAgent: 'websec-test/1.0',
    mode: 'safe',
    ...overrides,
  });
}

describe('HttpClient', () => {
  it('performs a basic GET request', async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html>hello</html>');
    });
    const result = await client().fetch(server.url);
    expect(result.status).toBe(200);
    expect(result.body).toContain('hello');
    expect(result.ok).toBe(true);
    expect(result.chain.length).toBe(1);
    await server.close();
  });

  it('follows redirects and records the chain', async () => {
    const server = await startServer((req, res) => {
      if (req.url === '/start') {
        res.writeHead(302, { Location: '/end' });
        res.end();
        return;
      }
      res.writeHead(200);
      res.end('done');
    });
    const result = await client().fetch(`${server.url}/start`);
    expect(result.status).toBe(200);
    expect(result.chain.length).toBe(2);
    expect(result.chain[0]?.status).toBe(302);
    expect(result.url).toBe(`${server.url}/end`);
    await server.close();
  });

  it('detects redirect loops', async () => {
    const server = await startServer((req, res) => {
      res.writeHead(302, { Location: req.url === '/a' ? '/b' : '/a' });
      res.end();
    });
    const result = await client().fetch(`${server.url}/a`);
    expect(result.loopDetected).toBe(true);
    await server.close();
  });

  it('stops after maxRedirects', async () => {
    const server = await startServer((req, res) => {
      const path = req.url ?? '/';
      const n = path === '/' ? 1 : Number(path.slice(1)) + 1;
      res.writeHead(302, { Location: `/${n}` });
      res.end();
    });
    const result = await client({ maxRedirects: 3 }).fetch(server.url);
    expect(result.chainExhausted).toBe(true);
    expect(result.chain.length).toBeLessThanOrEqual(5);
    await server.close();
  });

  it('throws a timeout error when the server stalls', async () => {
    const server = await startServer((_req, res) => {
      // never respond
      void res;
    });
    const c = client({ timeoutMs: 300 });
    await expect(c.fetch(server.url)).rejects.toThrow(TimeoutError);
    await server.close();
  });

  it('rejects unsupported schemes', async () => {
    await expect(client().fetch('ftp://example.com/')).rejects.toThrow(ScanError);
  });

  it('allows TRACE in lab mode', async () => {
    const server = await startServer((req, res) => {
      if (req.method === 'TRACE') {
        res.writeHead(200);
        res.end('trace-ok');
        return;
      }
      res.writeHead(200);
      res.end('x');
    });
    const result = await client({ mode: 'lab' }).fetch(server.url, { method: 'TRACE' });
    expect(result.status).toBe(200);
    await server.close();
  });

  it('strips sensitive headers from outgoing requests', async () => {
    const server = await startServer((req, res) => {
      res.writeHead(200);
      res.end('ok');
    });
    await client().fetch(server.url, {
      headers: { Authorization: 'Bearer secret', 'X-Custom': 'visible' },
    });
    const captured = server.requests[0];
    expect(captured.headers.authorization).toBeUndefined();
    expect(captured.headers['x-custom']).toBe('visible');
    await server.close();
  });

  it('sends the configured user agent', async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(200);
      res.end('ok');
    });
    await client({ userAgent: 'websec-agent/9' }).fetch(server.url);
    expect(server.requests[0]?.headers['user-agent']).toBe('websec-agent/9');
    await server.close();
  });

  it('truncates large response bodies', async () => {
    const big = 'x'.repeat(1024 * 1024);
    const server = await startServer((_req, res) => {
      res.writeHead(200);
      res.end(big);
    });
    const result = await client().fetch(server.url);
    expect(result.bodyTruncated).toBe(true);
    expect(result.body.length).toBeLessThan(big.length);
    await server.close();
  });

  it('collects set-cookie headers from every hop', async () => {
    const server = await startServer((req, res) => {
      if (req.url === '/start') {
        res.writeHead(302, { Location: '/end', 'Set-Cookie': 'hop=1; Path=/' });
        res.end();
        return;
      }
      res.writeHead(200, { 'Set-Cookie': 'final=2; Path=/' });
      res.end('ok');
    });
    const result = await client().fetch(`${server.url}/start`);
    const cookies = result.chain.flatMap((hop) => hop.setCookies);
    expect(cookies).toContain('hop=1; Path=/');
    expect(cookies).toContain('final=2; Path=/');
    await server.close();
  });

  it('rejects URLs with credentials', async () => {
    await expect(client().fetch('https://user:pass@example.com/')).rejects.toThrow(ScanError);
  });

  it('counts every request against the budget', async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(200);
      res.end('ok');
    });
    const c = client({ maxRequests: 2 });
    await c.fetch(server.url);
    await c.fetch(server.url);
    await expect(c.fetch(server.url)).rejects.toThrow(/budget/i);
    await server.close();
  });
});
