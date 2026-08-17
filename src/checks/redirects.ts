import type { CheckItem, Finding } from '../types/scanner.js';
import { makeFinding } from '../rules/registry.js';
import { isSameHostname } from '../utils/url.js';
import type { Check, CheckContext } from './context.js';

export const redirectsCheck: Check = async (ctx: CheckContext) => {
  const started = performance.now();
  const items: CheckItem[] = [];
  const findings: Finding[] = [];

  const { target, initial, httpsProbe, mode, isLocal } = ctx;
  const initialUrl = new URL(initial.url);
  const overHttps = initialUrl.protocol === 'https:';
  const chain = initial.chain;

  const hopUrls: (URL | null)[] = chain.map((hop) => {
    try {
      return new URL(hop.url);
    } catch {
      return null;
    }
  });

  const upgraded = chain.some((_, i) => {
    const a = hopUrls[i];
    const b = hopUrls[i + 1];
    return (
      a !== null &&
      b !== null &&
      a !== undefined &&
      b !== undefined &&
      a.protocol === 'http:' &&
      b.protocol === 'https:' &&
      isSameHostname(a, b)
    );
  });

  const downgraded = chain.some((_, i) => {
    const a = hopUrls[i];
    const b = hopUrls[i + 1];
    return (
      a !== null &&
      b !== null &&
      a !== undefined &&
      b !== undefined &&
      a.protocol === 'https:' &&
      b.protocol === 'http:'
    );
  });

  const crossHost = chain.some((_, i) => {
    const a = hopUrls[i];
    const b = hopUrls[i + 1];
    return a !== null && b !== null && a !== undefined && b !== undefined && !isSameHostname(a, b);
  });

  items.push({
    label: 'HTTPS enabled',
    status: overHttps ? 'passed' : 'warning',
    detail: overHttps ? 'TLS in use' : 'Served over plain HTTP',
  });
  if (!overHttps) {
    findings.push(
      makeFinding('https-not-enabled', `Target is served over ${target.protocol}`, {
        severity: isLocal ? 'INFO' : undefined,
      }),
    );
  }

  if (overHttps) {
    items.push({
      label: 'HTTP → HTTPS redirect',
      status: 'info',
      detail: 'Target itself is HTTPS',
    });
  } else if (upgraded) {
    items.push({
      label: 'HTTP → HTTPS redirect',
      status: 'passed',
      detail: 'HTTP is redirected to HTTPS',
    });
  } else if (httpsProbe !== null) {
    items.push({
      label: 'HTTP → HTTPS redirect',
      status: 'failed',
      detail: 'HTTPS answers but HTTP is not redirected',
    });
    findings.push(
      makeFinding(
        'missing-https-redirect',
        `HTTPS endpoint responds with status ${httpsProbe.status} but plain HTTP is served directly`,
      ),
    );
  } else if (mode === 'passive') {
    items.push({
      label: 'HTTP → HTTPS redirect',
      status: 'skipped',
      detail: 'Not probed in passive mode',
    });
  } else {
    items.push({
      label: 'HTTP → HTTPS redirect',
      status: 'info',
      detail: 'HTTPS endpoint unavailable',
    });
  }

  if (downgraded) {
    items.push({
      label: 'Insecure redirect',
      status: 'failed',
      detail: 'HTTPS → HTTP downgrade observed',
    });
    findings.push(
      makeFinding('insecure-redirect', 'A redirect hop downgrades from HTTPS to plain HTTP'),
    );
  } else {
    items.push({
      label: 'Insecure redirect',
      status: 'passed',
      detail: 'No HTTPS → HTTP downgrade',
    });
  }

  if (initial.loopDetected) {
    items.push({ label: 'Redirect loop', status: 'failed' });
    findings.push(
      makeFinding('redirect-loop', 'The redirect chain repeats a previously visited URL'),
    );
  } else {
    items.push({ label: 'Redirect loop', status: 'passed' });
  }

  if (initial.chainExhausted) {
    items.push({
      label: 'Redirect chain',
      status: 'warning',
      detail: `Redirect limit (${ctx.options.maxRedirects}) reached`,
    });
    findings.push(
      makeFinding(
        'redirect-chain-too-long',
        `Redirect chain exceeded ${ctx.options.maxRedirects} hops`,
      ),
    );
  } else {
    items.push({ label: 'Redirect chain', status: 'passed', detail: `${chain.length} hop(s)` });
  }

  if (crossHost) {
    items.push({
      label: 'Cross-host redirect',
      status: 'warning',
      detail: 'Redirect leaves the target host',
    });
    findings.push(makeFinding('cross-host-redirect', 'A redirect hop changes the hostname'));
  } else {
    items.push({ label: 'Cross-host redirect', status: 'passed' });
  }

  return {
    id: 'redirects',
    title: 'HTTP',
    category: 'redirects',
    items,
    findings,
    durationMs: performance.now() - started,
  };
};
