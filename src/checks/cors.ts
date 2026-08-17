import type { CheckItem, Finding } from '../types/scanner.js';
import { analyzeCors } from '../rules/index.js';
import type { Check, CheckContext } from './context.js';

function corsFromHeaders(
  headers: Headers,
  requestedOrigin: string | null,
  reflectedOrigin: string | null,
) {
  return analyzeCors({
    allowOrigin: headers.get('access-control-allow-origin'),
    allowCredentials: headers.get('access-control-allow-credentials'),
    allowMethods: headers.get('access-control-allow-methods'),
    allowHeaders: headers.get('access-control-allow-headers'),
    reflectedOrigin,
    requestedOrigin,
  });
}

export const corsCheck: Check = async (ctx: CheckContext) => {
  const started = performance.now();
  const items: CheckItem[] = [];
  const findings: Finding[] = [];

  const headers = ctx.initial.headers;
  const acao = headers.get('access-control-allow-origin');
  const acac = headers.get('access-control-allow-credentials');
  const acam = headers.get('access-control-allow-methods');
  const acah = headers.get('access-control-allow-headers');

  const initial = corsFromHeaders(headers, null, null);
  findings.push(...initial.findings);

  items.push({
    label: 'Access-Control-Allow-Origin',
    status: acao === null ? 'info' : initial.status,
    detail: acao === null ? 'Not configured' : acao.trim(),
  });
  items.push({
    label: 'Access-Control-Allow-Credentials',
    status: acac === null ? 'info' : initial.status === 'passed' ? 'passed' : initial.status,
    detail: acac === null ? 'Not configured' : acac.trim(),
  });
  items.push({
    label: 'Access-Control-Allow-Methods',
    status: acam === null ? 'info' : acam.trim() === '*' ? 'warning' : 'passed',
    detail: acam === null ? 'Not configured' : acam.trim(),
  });
  items.push({
    label: 'Access-Control-Allow-Headers',
    status: acah === null ? 'info' : acah.trim() === '*' ? 'warning' : 'passed',
    detail: acah === null ? 'Not configured' : acah.trim(),
  });

  if (ctx.mode === 'passive') {
    items.push({
      label: 'Origin reflection',
      status: 'skipped',
      detail: 'Requires safe or lab mode',
    });
  } else {
    const origin = 'https://attacker.example';
    let probe: Awaited<ReturnType<typeof ctx.http.fetch>> | null = null;
    try {
      probe = await ctx.http.fetch(ctx.target, { headers: { Origin: origin } });
    } catch {
      probe = null;
    }
    if (probe === null) {
      items.push({ label: 'Origin reflection', status: 'info', detail: 'Probe failed' });
    } else {
      const reflected = probe.headers.get('access-control-allow-origin');
      const reflection = corsFromHeaders(probe.headers, origin, reflected);
      findings.push(...reflection.findings);
      items.push({
        label: 'Origin reflection',
        status: reflected === origin ? 'failed' : 'passed',
        detail: reflected === null ? 'No reflection' : `Reflected: ${reflected.trim()}`,
      });
    }
  }

  return {
    id: 'cors',
    title: 'CORS',
    category: 'cors',
    items,
    findings,
    durationMs: performance.now() - started,
  };
};
