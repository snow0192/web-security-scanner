import type { CheckItem, Finding, Severity } from '../types/scanner.js';
import {
  analyzeCookie,
  analyzeCors,
  analyzeCsp,
  analyzeDisclosureHeaders,
  analyzeHsts,
  parseCookie,
} from '../rules/index.js';
import { makeFinding } from '../rules/registry.js';
import { analyzeErrorBody } from '../utils/error-body.js';
import { extractForms, hasCsrfToken } from '../utils/html.js';
import { joinPath } from '../utils/url.js';
import type { Check, CheckContext } from './context.js';

export const LAB_ENDPOINT_PATHS = [
  '/headers',
  '/cookies',
  '/cors',
  '/error',
  '/info',
  '/forms',
  '/insecure',
  '/secure',
];

function hasFindingAbove(findings: Finding[], severity: Severity): boolean {
  const order: Severity[] = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
  const min = order.indexOf(severity);
  return findings.some((f) => order.indexOf(f.severity) >= min);
}

export const labEndpointsCheck: Check = async (ctx: CheckContext) => {
  const started = performance.now();
  const items: CheckItem[] = [];
  const findings: Finding[] = [];

  if (ctx.mode !== 'lab' || ctx.target.pathname !== '/') {
    items.push({
      label: 'Lab endpoints',
      status: 'skipped',
      detail: 'Lab mode origin-root scans only',
    });
    return {
      id: 'lab-endpoints',
      title: 'LAB ENDPOINTS',
      category: 'misc',
      items,
      findings,
      durationMs: performance.now() - started,
    };
  }

  const endpoints = ctx.config.labEndpoints ?? LAB_ENDPOINT_PATHS;

  for (const path of endpoints) {
    let response: Awaited<ReturnType<typeof ctx.http.fetch>>;
    try {
      response = await ctx.http.fetch(joinPath(ctx.target, path));
    } catch {
      items.push({ label: path, status: 'info', detail: 'Unreachable' });
      continue;
    }

    const pathFindings: Finding[] = [];
    const overHttps = response.url.startsWith('https://');

    const hsts = analyzeHsts(
      response.headers.get('strict-transport-security') ?? undefined,
      overHttps,
    );
    const csp = analyzeCsp(response.headers.get('content-security-policy') ?? undefined);
    pathFindings.push(...hsts.findings, ...csp.findings);

    if (!response.headers.get('x-content-type-options')) {
      pathFindings.push(makeFinding('missing-xcto', `[${path}] X-Content-Type-Options missing`));
    }
    if (!response.headers.get('x-frame-options') && !csp.directives.has('frame-ancestors')) {
      pathFindings.push(makeFinding('missing-xfo', `[${path}] X-Frame-Options missing`));
    }
    if (!response.headers.get('referrer-policy')) {
      pathFindings.push(
        makeFinding('missing-referrer-policy', `[${path}] Referrer-Policy missing`),
      );
    }
    if (!response.headers.get('permissions-policy')) {
      pathFindings.push(
        makeFinding('missing-permissions-policy', `[${path}] Permissions-Policy missing`),
      );
    }

    const seenCookies = new Set<string>();
    for (const hop of response.chain) {
      for (const rawCookie of hop.setCookies) {
        const parsed = parseCookie(rawCookie);
        if (seenCookies.has(parsed.name)) continue;
        seenCookies.add(parsed.name);
        pathFindings.push(...analyzeCookie(parsed));
      }
    }

    const cors = analyzeCors({
      allowOrigin: response.headers.get('access-control-allow-origin'),
      allowCredentials: response.headers.get('access-control-allow-credentials'),
      allowMethods: response.headers.get('access-control-allow-methods'),
      allowHeaders: response.headers.get('access-control-allow-headers'),
      reflectedOrigin: null,
      requestedOrigin: null,
    });
    pathFindings.push(...cors.findings);

    pathFindings.push(...analyzeDisclosureHeaders(response.headers).findings);

    if (path === '/error' || path === '/debug') {
      pathFindings.push(...analyzeErrorBody(response.body).findings);
    }

    if (path === '/forms') {
      const forms = extractForms(response.body);
      const withoutCsrf = forms.filter((f) => !hasCsrfToken(f));
      if (withoutCsrf.length > 0) {
        pathFindings.push(
          makeFinding('form-no-csrf', `[${path}] ${withoutCsrf.length} form(s) without CSRF token`),
        );
      }
    }

    const tagged = pathFindings.map((f) => ({ ...f, evidence: `[${path}] ${f.evidence}` }));
    findings.push(...tagged);

    if (tagged.length === 0) {
      items.push({ label: path, status: 'passed', detail: 'Clean' });
    } else if (hasFindingAbove(tagged, 'MEDIUM')) {
      items.push({ label: path, status: 'failed', detail: `${tagged.length} finding(s)` });
    } else {
      items.push({ label: path, status: 'warning', detail: `${tagged.length} finding(s)` });
    }
  }

  return {
    id: 'lab-endpoints',
    title: 'LAB ENDPOINTS',
    category: 'misc',
    items,
    findings,
    durationMs: performance.now() - started,
  };
};
