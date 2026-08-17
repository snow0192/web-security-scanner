import type { CheckItem, Finding } from '../types/scanner.js';
import { makeFinding } from '../rules/registry.js';
import { joinPath } from '../utils/url.js';
import type { Check, CheckContext } from './context.js';

const DIRECTORY_CANDIDATES = ['/uploads', '/static', '/assets', '/public', '/images'];

const LISTING_RE = /(?:Index of |Parent Directory|<pre>.*<a href=)/i;

export const miscCheck: Check = async (ctx: CheckContext) => {
  const started = performance.now();
  const items: CheckItem[] = [];
  const findings: Finding[] = [];

  if (ctx.mode === 'passive') {
    items.push({ label: 'security.txt', status: 'skipped', detail: 'Requires safe or lab mode' });
    items.push({ label: 'robots.txt', status: 'skipped', detail: 'Requires safe or lab mode' });
    items.push({
      label: 'Directory listing',
      status: 'skipped',
      detail: 'Requires safe or lab mode',
    });
    return {
      id: 'misc',
      title: 'SECURITY.TXT / ROBOTS.TXT',
      category: 'misc',
      items,
      findings,
      durationMs: performance.now() - started,
    };
  }

  let securityTxtFound = false;
  for (const path of ['/.well-known/security.txt', '/.security.txt']) {
    try {
      const response = await ctx.http.fetch(joinPath(ctx.target, path));
      if (response.status === 200) {
        securityTxtFound = true;
        break;
      }
    } catch {
      // ignore individual probe failures
    }
  }
  if (securityTxtFound) {
    items.push({ label: 'security.txt', status: 'passed', detail: 'Published' });
  } else {
    items.push({ label: 'security.txt', status: 'warning', detail: 'Not published' });
    findings.push(
      makeFinding(
        'missing-security-txt',
        'No security.txt at /.well-known/security.txt or /.security.txt',
      ),
    );
  }

  try {
    const robots = await ctx.http.fetch(joinPath(ctx.target, '/robots.txt'));
    if (robots.status === 200) {
      const lines = robots.body
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line !== '' && !line.startsWith('#'));
      items.push({
        label: 'robots.txt',
        status: 'passed',
        detail: `${lines.length} rule line(s)`,
      });
    } else {
      items.push({ label: 'robots.txt', status: 'info', detail: `Not present (${robots.status})` });
    }
  } catch {
    items.push({ label: 'robots.txt', status: 'info', detail: 'Unreachable' });
  }

  if (ctx.mode === 'lab' && ctx.target.pathname === '/') {
    let listed: string | null = null;
    for (const dir of DIRECTORY_CANDIDATES) {
      try {
        const response = await ctx.http.fetch(joinPath(ctx.target, dir));
        if (response.status === 200 && LISTING_RE.test(response.body)) {
          listed = dir;
          break;
        }
      } catch {
        // ignore individual probe failures
      }
    }
    if (listed !== null) {
      items.push({
        label: 'Directory listing',
        status: 'failed',
        detail: `${listed} returns an index listing`,
      });
      findings.push(
        makeFinding('directory-listing-enabled', `GET ${listed} returns a directory index listing`),
      );
    } else {
      items.push({ label: 'Directory listing', status: 'passed', detail: 'No listing detected' });
    }
  } else {
    items.push({
      label: 'Directory listing',
      status: 'skipped',
      detail: ctx.mode === 'lab' ? 'Origin-root scans only' : 'Lab mode only',
    });
  }

  return {
    id: 'misc',
    title: 'SECURITY.TXT / ROBOTS.TXT',
    category: 'misc',
    items,
    findings,
    durationMs: performance.now() - started,
  };
};
