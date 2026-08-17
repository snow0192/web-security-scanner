import { describe, expect, it } from 'vitest';

import { miscCheck } from '../../src/checks/misc.js';
import { contextFor } from '../helpers/context.js';

const SECURITY_TXT = 'Contact: mailto:security@example.com\nExpires: 2026-12-31T00:00:00.000Z\n';

describe('miscCheck', () => {
  it('skips probes in passive mode', async () => {
    const { ctx, server } = await contextFor('/', 'passive', { '/': { body: 'x' } });
    const before = server.requests.length;
    await miscCheck(ctx);
    expect(server.requests.length).toBe(before);
    await server.close();
  });

  it('reports security.txt as published', async () => {
    const { ctx, server } = await contextFor('/', 'safe', {
      '/': { body: 'x' },
      '/.well-known/security.txt': { body: SECURITY_TXT },
    });
    const result = await miscCheck(ctx);
    expect(result.findings).toEqual([]);
    const item = result.items.find((i) => i.label === 'security.txt');
    expect(item?.status).toBe('passed');
    await server.close();
  });

  it('finds security.txt at the legacy location', async () => {
    const { ctx, server } = await contextFor('/', 'safe', {
      '/': { body: 'x' },
      '/.well-known/security.txt': { status: 404, body: '' },
      '/.security.txt': { body: SECURITY_TXT },
    });
    const result = await miscCheck(ctx);
    const item = result.items.find((i) => i.label === 'security.txt');
    expect(item?.status).toBe('passed');
    await server.close();
  });

  it('reports missing security.txt as INFO', async () => {
    const { ctx, server } = await contextFor('/', 'safe', {
      '/': { body: 'x' },
      '*': { status: 404, body: '' },
    });
    const result = await miscCheck(ctx);
    const finding = result.findings.find((f) => f.id === 'missing-security-txt');
    expect(finding).toBeDefined();
    expect(finding?.severity).toBe('INFO');
    await server.close();
  });

  it('reports robots.txt presence without findings', async () => {
    const { ctx, server } = await contextFor('/', 'safe', {
      '/': { body: 'x' },
      '/.well-known/security.txt': { status: 404, body: '' },
      '/.security.txt': { status: 404, body: '' },
      '/robots.txt': { body: 'User-agent: *\nDisallow: /admin\n' },
    });
    const result = await miscCheck(ctx);
    const item = result.items.find((i) => i.label === 'robots.txt');
    expect(item?.status).toBe('passed');
    expect(result.findings.some((f) => f.id === 'missing-robots-txt')).toBe(false);
    await server.close();
  });

  it('reports missing robots.txt as info', async () => {
    const { ctx, server } = await contextFor('/', 'safe', {
      '/': { body: 'x' },
      '*': { status: 404, body: '' },
    });
    const result = await miscCheck(ctx);
    const item = result.items.find((i) => i.label === 'robots.txt');
    expect(item?.status).toBe('info');
    await server.close();
  });

  it('detects directory listing in lab mode at origin root', async () => {
    const { ctx, server } = await contextFor('/', 'lab', {
      '/': { body: 'x' },
      '/.well-known/security.txt': { status: 404, body: '' },
      '/.security.txt': { status: 404, body: '' },
      '/robots.txt': { status: 404, body: '' },
      '/uploads': {
        body: '<html><head><title>Index of /uploads</title></head><body><pre><a href="../">../</a></pre></body></html>',
      },
    });
    const result = await miscCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('directory-listing-enabled');
    const item = result.items.find((i) => i.label === 'Directory listing');
    expect(item?.status).toBe('failed');
    await server.close();
  });

  it('does not probe directory listing outside origin root', async () => {
    const { ctx, server } = await contextFor('/secure', 'lab', {
      '/secure': { body: 'x' },
      '/uploads': { body: '<title>Index of /uploads</title>' },
    });
    const result = await miscCheck(ctx);
    expect(result.findings.map((f) => f.id)).not.toContain('directory-listing-enabled');
    const item = result.items.find((i) => i.label === 'Directory listing');
    expect(item?.status).toBe('skipped');
    await server.close();
  });

  it('does not probe directory listing outside lab mode', async () => {
    const { ctx, server } = await contextFor('/', 'safe', {
      '/': { body: 'x' },
      '/uploads': { body: '<title>Index of /uploads</title>' },
    });
    const result = await miscCheck(ctx);
    expect(result.findings.map((f) => f.id)).not.toContain('directory-listing-enabled');
    await server.close();
  });
});
