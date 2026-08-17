import { describe, expect, it } from 'vitest';

import { formsCheck } from '../../src/checks/forms.js';
import { contextFor } from '../helpers/context.js';

const FORM_NO_CSRF = '<form action="/submit" method="post"><input type="text" name="q"></form>';
const FORM_WITH_CSRF =
  '<form action="/submit" method="post"><input type="hidden" name="csrf_token" value="abc"><input type="text" name="q"></form>';
const FORM_HTTP_ACTION =
  '<form action="http://example.test/login" method="post"><input name="u"></form>';

describe('formsCheck', () => {
  it('reports info when no forms are present', async () => {
    const { ctx, server } = await contextFor('/', 'safe', { '/': { body: '<html></html>' } });
    const result = await formsCheck(ctx);
    expect(result.findings).toEqual([]);
    expect(result.items[0]?.status).toBe('info');
    await server.close();
  });

  it('passes forms with CSRF tokens', async () => {
    const { ctx, server } = await contextFor('/', 'safe', { '/': { body: FORM_WITH_CSRF } });
    const result = await formsCheck(ctx);
    expect(result.findings).toEqual([]);
    await server.close();
  });

  it('flags forms without CSRF tokens', async () => {
    const { ctx, server } = await contextFor('/', 'safe', { '/': { body: FORM_NO_CSRF } });
    const result = await formsCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('form-no-csrf');
    await server.close();
  });

  it('downgrades form-no-csrf to LOW in safe mode', async () => {
    const { ctx, server } = await contextFor('/', 'safe', { '/': { body: FORM_NO_CSRF } });
    const result = await formsCheck(ctx);
    const finding = result.findings.find((f) => f.id === 'form-no-csrf');
    expect(finding?.severity).toBe('LOW');
    await server.close();
  });

  it('keeps form-no-csrf at MEDIUM in lab mode', async () => {
    const { ctx, server } = await contextFor('/', 'lab', { '/': { body: FORM_NO_CSRF } });
    const result = await formsCheck(ctx);
    const finding = result.findings.find((f) => f.id === 'form-no-csrf');
    expect(finding?.severity).toBe('MEDIUM');
    await server.close();
  });

  it('flags forms submitting over HTTP', async () => {
    const { ctx, server } = await contextFor('/', 'safe', { '/': { body: FORM_HTTP_ACTION } });
    const result = await formsCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('form-insecure-action');
    const item = result.items.find((i) => i.label === 'Form transport');
    expect(item?.status).toBe('failed');
    await server.close();
  });

  it('parses multiple forms', async () => {
    const { ctx, server } = await contextFor('/', 'safe', {
      '/': { body: `${FORM_NO_CSRF}${FORM_WITH_CSRF}` },
    });
    const result = await formsCheck(ctx);
    const item = result.items.find((i) => i.label === 'Forms found');
    expect(item?.detail).toContain('2');
    await server.close();
  });

  it('detects CSRF via different token names', async () => {
    const html =
      '<form action="/x"><input type="hidden" name="authenticity_token" value="t"></form>';
    const { ctx, server } = await contextFor('/', 'safe', { '/': { body: html } });
    const result = await formsCheck(ctx);
    expect(result.findings.map((f) => f.id)).not.toContain('form-no-csrf');
    await server.close();
  });

  it('flags forms without explicit action on HTTPS pages', async () => {
    const { ctx, server } = await contextFor('/', 'safe', {
      '/': { body: '<form method="post"><input name="a"></form>' },
    });
    ctx.initial = { ...ctx.initial, url: ctx.initial.url.replace('http://', 'https://') };
    const result = await formsCheck(ctx);
    expect(result.findings.map((f) => f.id)).toContain('form-insecure-action');
    await server.close();
  });

  it('passes GET forms', async () => {
    const { ctx, server } = await contextFor('/', 'safe', {
      '/': { body: '<form action="/search" method="get"><input name="q"></form>' },
    });
    const result = await formsCheck(ctx);
    expect(result.findings.map((f) => f.id)).not.toContain('form-no-csrf');
    await server.close();
  });
});
