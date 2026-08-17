import { describe, expect, it } from 'vitest';

import { corsCheck } from '../../src/checks/cors.js';
import { contextFor } from '../helpers/context.js';

describe('corsCheck', () => {
  it('reports info when no CORS headers are present', async () => {
    const { ctx, server } = await contextFor('/', 'passive', { '/': { body: 'x' } });
    const result = await corsCheck(ctx);
    expect(result.findings).toEqual([]);
    const acao = result.items.find((i) => i.label === 'Access-Control-Allow-Origin');
    expect(acao?.status).toBe('info');
    await server.close();
  });

  it('flags wildcard origin in passive mode', async () => {
    const { ctx, server } = await contextFor('/', 'passive', {
      '/': { headers: { 'Access-Control-Allow-Origin': '*' }, body: 'x' },
    });
    const result = await corsCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('cors-wildcard');
    await server.close();
  });

  it('flags wildcard with credentials as HIGH', async () => {
    const { ctx, server } = await contextFor('/', 'passive', {
      '/': {
        headers: { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Credentials': 'true' },
        body: 'x',
      },
    });
    const result = await corsCheck(ctx);
    const finding = result.findings.find((f) => f.id === 'cors-wildcard-with-credentials');
    expect(finding?.severity).toBe('HIGH');
    await server.close();
  });

  it('does not probe reflection in passive mode', async () => {
    const { ctx, server } = await contextFor('/', 'passive', { '/': { body: 'x' } });
    const before = server.requests.length;
    await corsCheck(ctx);
    expect(server.requests.length).toBe(before);
    const item = (await corsCheck(ctx)).items.find((i) => i.label === 'Origin reflection');
    expect(item?.status).toBe('skipped');
    await server.close();
  });

  it('detects reflected origins in safe mode', async () => {
    const { ctx, server } = await contextFor('/', 'safe', {
      '/': (req) => ({
        headers: {
          'Access-Control-Allow-Origin': req.headers.origin ?? '*',
          'Access-Control-Allow-Credentials': 'true',
        },
        body: 'x',
      }),
    });
    const result = await corsCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('cors-reflected-origin-credentials');
    const item = result.items.find((i) => i.label === 'Origin reflection');
    expect(item?.status).toBe('failed');
    await server.close();
  });

  it('detects reflection without credentials', async () => {
    const { ctx, server } = await contextFor('/', 'safe', {
      '/': (req) => ({
        headers: { 'Access-Control-Allow-Origin': req.headers.origin ?? '*' },
        body: 'x',
      }),
    });
    const result = await corsCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('cors-reflected-origin');
    await server.close();
  });

  it('passes when no reflection occurs', async () => {
    const { ctx, server } = await contextFor('/', 'safe', {
      '/': { headers: { 'Access-Control-Allow-Origin': 'https://app.example.com' }, body: 'x' },
    });
    const result = await corsCheck(ctx);
    expect(result.findings).toEqual([]);
    await server.close();
  });

  it('flags wildcard methods and headers', async () => {
    const { ctx, server } = await contextFor('/', 'passive', {
      '/': {
        headers: {
          'Access-Control-Allow-Methods': '*',
          'Access-Control-Allow-Headers': '*',
        },
        body: 'x',
      },
    });
    const result = await corsCheck(ctx);
    const methodsItem = result.items.find((i) => i.label === 'Access-Control-Allow-Methods');
    const headersItem = result.items.find((i) => i.label === 'Access-Control-Allow-Headers');
    expect(methodsItem?.status).toBe('warning');
    expect(headersItem?.status).toBe('warning');
    await server.close();
  });

  it('probe sends Origin header', async () => {
    const { ctx, server } = await contextFor('/', 'safe', { '/': { body: 'x' } });
    await corsCheck(ctx);
    const probe = server.requests.find(
      (r) => r.headers.origin !== undefined && r.headers.origin !== '',
    );
    expect(probe).toBeDefined();
    expect(probe?.headers.origin).toBe('https://attacker.example');
    await server.close();
  });
});
