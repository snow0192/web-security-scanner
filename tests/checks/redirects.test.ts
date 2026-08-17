import { describe, expect, it } from 'vitest';

import { redirectsCheck } from '../../src/checks/redirects.js';
import { contextFor } from '../helpers/context.js';

describe('redirectsCheck', () => {
  it('passes for HTTPS targets', async () => {
    const { ctx, server } = await contextFor('/', 'passive', { '/': { body: 'x' } });
    ctx.initial = { ...ctx.initial, url: ctx.initial.url.replace('http://', 'https://') };
    const result = await redirectsCheck(ctx);
    const item = result.items.find((i) => i.label === 'HTTPS enabled');
    expect(item?.status).toBe('passed');
    expect(result.findings.map((f) => f.id)).not.toContain('https-not-enabled');
    await server.close();
  });

  it('flags plain HTTP targets', async () => {
    const { ctx, server } = await contextFor('/', 'safe', { '/': { body: 'x' } });
    const result = await redirectsCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('https-not-enabled');
    await server.close();
  });

  it('detects an HTTP to HTTPS upgrade', async () => {
    const { ctx, server } = await contextFor('/start', 'passive', {
      '/start': { status: 301, headers: { Location: '/final' }, body: '' },
      '/final': { body: 'x' },
    });
    ctx.initial = {
      ...ctx.initial,
      chain: [
        { url: ctx.initial.chain[0]?.url ?? '', status: 301, setCookies: [] },
        { url: ctx.initial.url.replace('http://', 'https://'), status: 200, setCookies: [] },
      ],
    };
    const result = await redirectsCheck(ctx);
    const item = result.items.find((i) => i.label === 'HTTP → HTTPS redirect');
    expect(item?.status).toBe('passed');
    await server.close();
  });

  it('flags a redirect loop', async () => {
    const { ctx, server } = await contextFor('/start', 'passive', {
      '/start': { status: 302, headers: { Location: '/loop' }, body: '' },
      '/loop': { status: 302, headers: { Location: '/start' }, body: '' },
    });
    const result = await redirectsCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('redirect-loop');
    const item = result.items.find((i) => i.label === 'Redirect loop');
    expect(item?.status).toBe('failed');
    await server.close();
  });

  it('flags an insecure HTTPS to HTTP downgrade', async () => {
    const { ctx, server } = await contextFor('/start', 'passive', {
      '/start': { body: 'x' },
    });
    ctx.initial = {
      ...ctx.initial,
      chain: [
        { url: ctx.initial.url.replace('http://', 'https://'), status: 301, setCookies: [] },
        { url: ctx.initial.url, status: 200, setCookies: [] },
      ],
    };
    const result = await redirectsCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('insecure-redirect');
    await server.close();
  });

  it('flags cross-host redirects', async () => {
    const { ctx, server } = await contextFor('/start', 'passive', {
      '/start': { status: 302, headers: { Location: '/next' }, body: '' },
      '/next': { body: 'x' },
      '*': { body: 'x' },
    });
    ctx.initial = {
      ...ctx.initial,
      chain: [
        { url: ctx.initial.chain[0]?.url ?? server.url, status: 302, setCookies: [] },
        { url: 'http://other.test/x', status: 200, setCookies: [] },
      ],
    };
    const result = await redirectsCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('cross-host-redirect');
    await server.close();
  });

  it('flags an exhausted redirect chain', async () => {
    const { ctx, server } = await contextFor('/0', 'passive', {
      '/0': { status: 302, headers: { Location: '/1' }, body: '' },
      '/1': { status: 302, headers: { Location: '/2' }, body: '' },
      '/2': { status: 302, headers: { Location: '/3' }, body: '' },
      '/3': { status: 302, headers: { Location: '/4' }, body: '' },
      '/4': { status: 302, headers: { Location: '/5' }, body: '' },
      '/5': { status: 302, headers: { Location: '/6' }, body: '' },
      '/6': { status: 302, headers: { Location: '/7' }, body: '' },
      '*': { body: 'x' },
    });
    const result = await redirectsCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('redirect-chain-too-long');
    await server.close();
  });

  it('skips https probe in passive mode', async () => {
    const { ctx, server } = await contextFor('/', 'passive', { '/': { body: 'x' } });
    const before = server.requests.length;
    await redirectsCheck(ctx);
    expect(server.requests.length).toBe(before);
    const item = (await redirectsCheck(ctx)).items.find((i) => i.label === 'HTTP → HTTPS redirect');
    expect(item?.status).toBe('skipped');
    await server.close();
  });

  it('reports HTTPS unavailable when the probe fails', async () => {
    const { ctx, server } = await contextFor('/', 'safe', { '/': { body: 'x' } });
    const result = await redirectsCheck(ctx);
    const item = result.items.find((i) => i.label === 'HTTP → HTTPS redirect');
    expect(item?.status).toBe('info');
    await server.close();
  });

  it('reports a finding when HTTPS answers but no redirect exists', async () => {
    const { ctx, server } = await contextFor('/', 'safe', { '/': { body: 'x' } });
    ctx.httpsProbe = {
      ok: true,
      url: 'https://127.0.0.1:1/',
      status: 200,
      statusText: 'OK',
      headers: new Headers(),
      body: 'x',
      bodyTruncated: false,
      chain: [],
      loopDetected: false,
      chainExhausted: false,
      durationMs: 1,
      error: null,
      tls: null,
    };
    const result = await redirectsCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('missing-https-redirect');
    await server.close();
  });

  it('downgrades https-not-enabled to INFO for local targets', async () => {
    const { ctx, server } = await contextFor('/', 'safe', { '/': { body: 'x' } });
    const result = await redirectsCheck(ctx);
    const finding = result.findings.find((f) => f.id === 'https-not-enabled');
    expect(finding?.severity).toBe('INFO');
    await server.close();
  });
});
