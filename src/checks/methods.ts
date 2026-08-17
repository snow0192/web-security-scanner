import type { CheckItem, Finding } from '../types/scanner.js';
import { makeFinding } from '../rules/registry.js';
import type { Check, CheckContext } from './context.js';

export const methodsCheck: Check = async (ctx: CheckContext) => {
  const started = performance.now();
  const items: CheckItem[] = [];
  const findings: Finding[] = [];

  if (ctx.mode === 'passive') {
    items.push({ label: 'HTTP methods', status: 'skipped', detail: 'Requires safe or lab mode' });
    return {
      id: 'methods',
      title: 'HTTP METHODS',
      category: 'methods',
      items,
      findings,
      durationMs: performance.now() - started,
    };
  }

  let opt: Awaited<ReturnType<typeof ctx.http.fetch>> | null = null;
  try {
    opt = await ctx.http.fetch(ctx.target, { method: 'OPTIONS' });
  } catch {
    opt = null;
  }

  if (opt === null) {
    items.push({ label: 'OPTIONS', status: 'info', detail: 'Request failed' });
  } else if (opt.status === 405 || opt.status === 501 || opt.status === 404) {
    items.push({ label: 'OPTIONS', status: 'info', detail: `Server answered ${opt.status}` });
  } else {
    items.push({ label: 'OPTIONS', status: 'passed', detail: `Answered ${opt.status}` });
    const allow = opt.headers.get('allow');
    if (allow !== null && allow.trim() !== '') {
      const methods = allow
        .split(',')
        .map((m) => m.trim().toUpperCase())
        .filter((m) => m !== '');
      const dangerous = methods.filter((m) => ['TRACE', 'PUT', 'DELETE', 'PATCH'].includes(m));

      if (dangerous.length > 0) {
        items.push({ label: 'Allowed methods', status: 'warning', detail: allow.trim() });
        findings.push(makeFinding('unsafe-methods-allowed', `Allow: ${allow.trim()}`));
      } else {
        items.push({ label: 'Allowed methods', status: 'passed', detail: allow.trim() });
      }

      if (ctx.mode === 'lab') {
        if (methods.includes('TRACE')) {
          try {
            const trace = await ctx.http.fetch(ctx.target, {
              method: 'TRACE',
              headers: { 'X-Websec-Probe': '1' },
            });
            if (trace.status === 200 && trace.body.includes('X-Websec-Probe')) {
              items.push({
                label: 'TRACE',
                status: 'failed',
                detail: 'TRACE echoes request content',
              });
              findings.push(makeFinding('trace-enabled', 'TRACE request echoed the probe header'));
            } else if (trace.status === 200) {
              items.push({ label: 'TRACE', status: 'warning', detail: 'TRACE accepted' });
              findings.push(
                makeFinding('trace-enabled', `TRACE answered with status ${trace.status}`),
              );
            } else {
              items.push({
                label: 'TRACE',
                status: 'passed',
                detail: `Rejected (${trace.status})`,
              });
            }
          } catch {
            items.push({ label: 'TRACE', status: 'info', detail: 'Request failed' });
          }
        } else {
          items.push({ label: 'TRACE', status: 'passed', detail: 'Not allowed' });
        }

        if (methods.includes('PUT')) {
          try {
            const put = await ctx.http.fetch(ctx.target, { method: 'PUT' });
            if (put.status >= 200 && put.status < 300) {
              items.push({
                label: 'PUT',
                status: 'warning',
                detail: `Accepted with ${put.status}`,
              });
              findings.push(
                makeFinding('put-enabled', `PUT to ${ctx.target.pathname} answered ${put.status}`),
              );
            } else {
              items.push({ label: 'PUT', status: 'passed', detail: `Rejected (${put.status})` });
            }
          } catch {
            items.push({ label: 'PUT', status: 'info', detail: 'Request failed' });
          }
        } else {
          items.push({ label: 'PUT', status: 'passed', detail: 'Not allowed' });
        }
      } else {
        items.push({ label: 'TRACE / PUT probing', status: 'skipped', detail: 'Lab mode only' });
      }
    } else {
      items.push({ label: 'Allowed methods', status: 'info', detail: 'No Allow header returned' });
    }
  }

  return {
    id: 'methods',
    title: 'HTTP METHODS',
    category: 'methods',
    items,
    findings,
    durationMs: performance.now() - started,
  };
};
