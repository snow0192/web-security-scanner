import type { CheckItem, Finding } from '../types/scanner.js';
import { analyzeDisclosureHeaders } from '../rules/index.js';
import { makeFinding } from '../rules/registry.js';
import { analyzeErrorBody } from '../utils/error-body.js';
import { randomHex } from '../utils/masking.js';
import { childPath, joinPath } from '../utils/url.js';
import type { Check, CheckContext } from './context.js';

export const informationDisclosureCheck: Check = async (ctx: CheckContext) => {
  const started = performance.now();
  const items: CheckItem[] = [];
  const findings: Finding[] = [];

  const disclosure = analyzeDisclosureHeaders(ctx.initial.headers);
  findings.push(...disclosure.findings);

  const server = ctx.initial.headers.get('server');
  items.push({
    label: 'Server header',
    status: server === null ? 'passed' : 'warning',
    detail: server === null ? 'Not exposed' : server.trim(),
  });

  const poweredBy = ctx.initial.headers.get('x-powered-by');
  items.push({
    label: 'X-Powered-By',
    status: poweredBy === null ? 'passed' : 'warning',
    detail: poweredBy === null ? 'Not exposed' : poweredBy.trim(),
  });

  if (ctx.mode === 'passive') {
    items.push({
      label: 'Error verbosity',
      status: 'skipped',
      detail: 'Requires safe or lab mode',
    });
  } else {
    const probePath = childPath(ctx.target, `websec-probe-${randomHex(8)}.txt`);
    let probe: Awaited<ReturnType<typeof ctx.http.fetch>> | null = null;
    try {
      probe = await ctx.http.fetch(probePath);
    } catch {
      probe = null;
    }
    if (probe === null) {
      items.push({ label: 'Error verbosity', status: 'info', detail: 'Probe request failed' });
    } else {
      const errorAnalysis = analyzeErrorBody(probe.body);
      findings.push(...errorAnalysis.findings);
      items.push({
        label: 'Error verbosity',
        status: errorAnalysis.findings.length === 0 ? 'passed' : 'failed',
        detail: `Probed ${probePath.pathname} (${probe.status})`,
      });
    }
  }

  if (ctx.mode === 'lab' && ctx.target.pathname === '/') {
    try {
      const debug = await ctx.http.fetch(joinPath(ctx.target, '/debug'));
      if (debug.status === 200) {
        items.push({
          label: 'Debug endpoints',
          status: 'failed',
          detail: '/debug responds with 200',
        });
        findings.push(makeFinding('debug-endpoint-exposed', 'GET /debug returns 200 [/debug]'));
      } else {
        items.push({ label: 'Debug endpoints', status: 'passed', detail: '/debug not exposed' });
      }
    } catch {
      items.push({ label: 'Debug endpoints', status: 'info', detail: '/debug unreachable' });
    }
  } else {
    items.push({
      label: 'Debug endpoints',
      status: 'skipped',
      detail: ctx.mode === 'lab' ? 'Origin-root scans only' : 'Lab mode only',
    });
  }

  return {
    id: 'information-disclosure',
    title: 'INFORMATION DISCLOSURE',
    category: 'disclosure',
    items,
    findings,
    durationMs: performance.now() - started,
  };
};
