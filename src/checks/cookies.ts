import type { CheckItem, Finding } from '../types/scanner.js';
import { analyzeCookie, parseCookie } from '../rules/index.js';
import { maskCookieValue } from '../utils/masking.js';
import type { ParsedCookie } from '../rules/cookies.js';
import type { Check, CheckContext } from './context.js';

function collectCookies(ctx: CheckContext): ParsedCookie[] {
  const raw: string[] = [];
  for (const hop of ctx.initial.chain) {
    raw.push(...hop.setCookies);
  }
  const byName = new Map<string, ParsedCookie>();
  for (const value of raw) {
    const parsed = parseCookie(value);
    if (!byName.has(parsed.name)) {
      byName.set(parsed.name, parsed);
    }
  }
  return [...byName.values()];
}

export const cookiesCheck: Check = async (ctx: CheckContext) => {
  const started = performance.now();
  const items: CheckItem[] = [];
  const findings: Finding[] = [];

  const cookies = collectCookies(ctx);

  if (cookies.length === 0) {
    items.push({ label: 'Cookies', status: 'info', detail: 'No Set-Cookie headers observed' });
    return {
      id: 'cookies',
      title: 'COOKIES',
      category: 'cookies',
      items,
      findings,
      durationMs: performance.now() - started,
    };
  }

  for (const cookie of cookies) {
    findings.push(...analyzeCookie(cookie));
  }

  const missingSecure = cookies.filter((c) => !c.secure).map((c) => c.name);
  const missingHttpOnly = cookies.filter((c) => !c.httpOnly).map((c) => c.name);
  const missingSameSite = cookies.filter((c) => c.sameSite === null).map((c) => c.name);

  items.push({
    label: 'Secure',
    status: missingSecure.length === 0 ? 'passed' : 'warning',
    detail:
      missingSecure.length === 0
        ? `${cookies.length} cookie(s) with Secure`
        : `Missing on: ${missingSecure.join(', ')}`,
  });
  items.push({
    label: 'HttpOnly',
    status: missingHttpOnly.length === 0 ? 'passed' : 'warning',
    detail:
      missingHttpOnly.length === 0
        ? `${cookies.length} cookie(s) with HttpOnly`
        : `Missing on: ${missingHttpOnly.join(', ')}`,
  });
  items.push({
    label: 'SameSite',
    status: missingSameSite.length === 0 ? 'passed' : 'warning',
    detail:
      missingSameSite.length === 0
        ? `${cookies.length} cookie(s) with SameSite`
        : `Missing on: ${missingSameSite.join(', ')}`,
  });

  for (const cookie of cookies) {
    const cookieFindings = analyzeCookie(cookie);
    const worst = cookieFindings.length > 0 ? 'warning' : 'passed';
    items.push({
      label: maskCookieValue(cookie.raw),
      status: worst,
      detail: cookieFindings.length === 0 ? 'Configured safely' : undefined,
    });
  }

  return {
    id: 'cookies',
    title: 'COOKIES',
    category: 'cookies',
    items,
    findings,
    durationMs: performance.now() - started,
  };
};
