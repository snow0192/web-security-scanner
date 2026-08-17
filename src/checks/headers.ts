import type { CheckItem, Finding } from '../types/scanner.js';
import { makeFinding } from '../rules/registry.js';
import { analyzeHsts, analyzeCsp } from '../rules/index.js';
import { hasPasswordField, extractForms } from '../utils/html.js';
import type { Check, CheckContext } from './context.js';

export const headersCheck: Check = async (ctx: CheckContext) => {
  const started = performance.now();
  const headers = ctx.initial.headers;
  const items: CheckItem[] = [];
  const findings: Finding[] = [];
  const overHttps = ctx.initial.url.startsWith('https://');

  const hsts = analyzeHsts(headers.get('strict-transport-security') ?? undefined, overHttps);
  items.push({
    label: 'Strict-Transport-Security',
    status: hsts.status,
    detail:
      hsts.status === 'passed' && overHttps
        ? `max-age=${hsts.maxAge ?? '?'}${hsts.includeSubDomains ? ', includeSubDomains' : ''}`
        : hsts.status === 'info'
          ? 'Not applicable over plain HTTP'
          : undefined,
  });
  findings.push(...hsts.findings);

  const csp = analyzeCsp(headers.get('content-security-policy') ?? undefined);
  items.push({
    label: 'Content-Security-Policy',
    status: csp.status,
    detail: csp.status === 'passed' ? 'Configured' : undefined,
  });
  findings.push(...csp.findings);

  const xcto = headers.get('x-content-type-options');
  if (xcto === null) {
    items.push({ label: 'X-Content-Type-Options', status: 'warning' });
    findings.push(makeFinding('missing-xcto', 'X-Content-Type-Options header is not present'));
  } else if (xcto.trim().toLowerCase() === 'nosniff') {
    items.push({ label: 'X-Content-Type-Options', status: 'passed', detail: 'nosniff' });
  } else {
    items.push({ label: 'X-Content-Type-Options', status: 'warning', detail: xcto.trim() });
    findings.push(makeFinding('xcto-not-nosniff', `X-Content-Type-Options: ${xcto.trim()}`));
  }

  const xfo = headers.get('x-frame-options');
  if (xfo === null) {
    if (csp.directives.has('frame-ancestors')) {
      items.push({
        label: 'X-Frame-Options',
        status: 'passed',
        detail: 'CSP frame-ancestors present',
      });
    } else {
      items.push({ label: 'X-Frame-Options', status: 'warning' });
      findings.push(makeFinding('missing-xfo', 'X-Frame-Options header is not present'));
    }
  } else if (xfo.trim().toLowerCase() === 'deny' || xfo.trim().toLowerCase() === 'sameorigin') {
    items.push({ label: 'X-Frame-Options', status: 'passed', detail: xfo.trim() });
  } else {
    items.push({ label: 'X-Frame-Options', status: 'warning', detail: xfo.trim() });
    findings.push(
      makeFinding('missing-xfo', `X-Frame-Options: ${xfo.trim()}`, {
        title: 'Weak X-Frame-Options value',
      }),
    );
  }

  const rp = headers.get('referrer-policy');
  if (rp === null) {
    items.push({ label: 'Referrer-Policy', status: 'warning' });
    findings.push(makeFinding('missing-referrer-policy', 'Referrer-Policy header is not present'));
  } else {
    items.push({ label: 'Referrer-Policy', status: 'passed', detail: rp.trim() });
  }

  const pp = headers.get('permissions-policy');
  if (pp === null) {
    items.push({ label: 'Permissions-Policy', status: 'warning' });
    findings.push(
      makeFinding('missing-permissions-policy', 'Permissions-Policy header is not present'),
    );
  } else {
    items.push({ label: 'Permissions-Policy', status: 'passed', detail: 'Configured' });
  }

  const cacheControl = headers.get('cache-control');
  const sensitivePage =
    hasPasswordField(ctx.initial.body) || extractForms(ctx.initial.body).length > 0;
  if (cacheControl === null) {
    if (sensitivePage) {
      items.push({ label: 'Cache-Control', status: 'warning' });
      findings.push(
        makeFinding(
          'missing-cache-control',
          'Cache-Control header is not present on a page with forms',
        ),
      );
    } else {
      items.push({ label: 'Cache-Control', status: 'info', detail: 'Not set (no forms detected)' });
    }
  } else if (/no-store|no-cache/i.test(cacheControl)) {
    items.push({ label: 'Cache-Control', status: 'passed', detail: cacheControl.trim() });
  } else if (sensitivePage) {
    items.push({ label: 'Cache-Control', status: 'warning', detail: cacheControl.trim() });
    findings.push(
      makeFinding(
        'missing-cache-control',
        `Cache-Control: ${cacheControl.trim()} on a page with forms`,
      ),
    );
  } else {
    items.push({ label: 'Cache-Control', status: 'passed', detail: cacheControl.trim() });
  }

  return {
    id: 'headers',
    title: 'SECURITY HEADERS',
    category: 'headers',
    items,
    findings,
    durationMs: performance.now() - started,
  };
};
