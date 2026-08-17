import { describe, expect, it } from 'vitest';

import { tlsCheck } from '../../src/checks/tls.js';
import {
  certForOtherHostname,
  expiredSelfSignedCert,
  selfSignedCertForLocalhost,
} from '../helpers/cert.js';
import { startHttpsServer } from '../helpers/server.js';
import { HttpClient } from '../../src/scanner/request.js';
import { scanOptions } from '../helpers/scan.js';

async function httpsFixture(cert: { key: string; cert: string }) {
  const server = await startHttpsServer(cert.key, cert.cert, (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
  });
  const http = new HttpClient({
    timeoutMs: 5000,
    maxRedirects: 5,
    minRequestIntervalMs: 0,
    maxRequests: 100,
    userAgent: 'websec-test/1.0',
    mode: 'safe',
  });
  const target = new URL(server.url);
  const initial = await http.fetch(target);
  const ctx = {
    target,
    mode: 'safe' as const,
    options: scanOptions({ mode: 'safe' }),
    config: { authorizedTargets: [] },
    http,
    initial,
    httpsProbe: null,
    isLocal: true,
  };
  return { ctx, server };
}

describe('tlsCheck', () => {
  it('passes for a valid self-signed localhost cert', async () => {
    const { ctx, server } = await httpsFixture(selfSignedCertForLocalhost());
    const result = await tlsCheck(ctx);
    expect(result.findings.map((f) => f.id)).not.toContain('certificate-expired');
    expect(result.findings.map((f) => f.id)).not.toContain('certificate-hostname-mismatch');
    await server.close();
  });

  it('flags an expired certificate', async () => {
    const { ctx, server } = await httpsFixture(expiredSelfSignedCert());
    const result = await tlsCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('certificate-expired');
    const item = result.items.find((i) => i.label === 'Certificate validity');
    expect(item?.status).toBe('failed');
    await server.close();
  });

  it('flags a hostname mismatch', async () => {
    const { ctx, server } = await httpsFixture(certForOtherHostname('evil.test'));
    const result = await tlsCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('certificate-hostname-mismatch');
    await server.close();
  });

  it('flags self-signed certificates', async () => {
    const { ctx, server } = await httpsFixture(selfSignedCertForLocalhost());
    const result = await tlsCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('certificate-self-signed');
    const item = result.items.find((i) => i.label === 'Certificate trust');
    expect(item?.status).toBe('warning');
    await server.close();
  });

  it('reports TLS protocol in the item detail', async () => {
    const { ctx, server } = await httpsFixture(selfSignedCertForLocalhost());
    const result = await tlsCheck(ctx);
    const item = result.items.find((i) => i.label === 'TLS protocol');
    expect(item?.detail).toBeTruthy();
    expect(item?.status).toBe('passed');
    await server.close();
  });

  it('reports info when no HTTPS connection was observed', async () => {
    const target = new URL('http://127.0.0.1:1/');
    const http = new HttpClient({
      timeoutMs: 5000,
      maxRedirects: 5,
      minRequestIntervalMs: 0,
      maxRequests: 100,
      userAgent: 'websec-test/1.0',
      mode: 'safe',
    });
    const ctx = {
      target,
      mode: 'safe' as const,
      options: scanOptions({ mode: 'safe' }),
      config: { authorizedTargets: [] },
      http,
      initial: {
        ok: false,
        url: target.href,
        status: 0,
        statusText: '',
        headers: new Headers(),
        body: '',
        bodyTruncated: false,
        chain: [],
        loopDetected: false,
        chainExhausted: false,
        durationMs: 1,
        error: 'unreachable',
        tls: null,
      },
      httpsProbe: null,
      isLocal: true,
    };
    const result = await tlsCheck(ctx);
    expect(result.items[0]?.status).toBe('info');
    expect(result.findings).toEqual([]);
  });
});
