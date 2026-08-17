import { describe, expect, it } from 'vitest';

import { analyzeDisclosureHeaders } from '../../src/rules/disclosure.js';

function headersOf(entries: Record<string, string>): Headers {
  const headers = new Headers();
  for (const [name, value] of Object.entries(entries)) {
    headers.set(name, value);
  }
  return headers;
}

describe('analyzeDisclosureHeaders', () => {
  it('passes when no disclosure headers are present', () => {
    const analysis = analyzeDisclosureHeaders(headersOf({ 'Content-Type': 'text/html' }));
    expect(analysis.findings).toEqual([]);
  });

  it('flags a Server header', () => {
    const analysis = analyzeDisclosureHeaders(headersOf({ Server: 'nginx' }));
    expect(analysis.findings.map((f) => f.id)).toContain('server-header-disclosure');
  });

  it('flags a Server header with version', () => {
    const analysis = analyzeDisclosureHeaders(headersOf({ Server: 'nginx/1.24.0' }));
    expect(analysis.findings.map((f) => f.id)).toContain('server-version-disclosure');
  });

  it('flags X-Powered-By', () => {
    const analysis = analyzeDisclosureHeaders(headersOf({ 'X-Powered-By': 'Express/4.18.2' }));
    expect(analysis.findings.map((f) => f.id)).toContain('framework-disclosure');
  });

  it('flags internal headers', () => {
    const analysis = analyzeDisclosureHeaders(headersOf({ 'X-AspNet-Version': '4.0.30319' }));
    expect(analysis.findings.map((f) => f.id)).toContain('internal-header-disclosure');
  });

  it('flags Via header', () => {
    const analysis = analyzeDisclosureHeaders(headersOf({ Via: '1.1 proxy' }));
    expect(analysis.findings.map((f) => f.id)).toContain('internal-header-disclosure');
  });

  it('flags multiple issues at once', () => {
    const analysis = analyzeDisclosureHeaders(
      headersOf({ Server: 'Apache/2.4.41', 'X-Powered-By': 'PHP/8.1.0' }),
    );
    const ids = analysis.findings.map((f) => f.id);
    expect(ids).toContain('server-version-disclosure');
    expect(ids).toContain('framework-disclosure');
  });

  it('treats version disclosure as LOW', () => {
    const analysis = analyzeDisclosureHeaders(headersOf({ Server: 'nginx/1.24.0' }));
    expect(analysis.findings[0]?.severity).toBe('LOW');
  });
});
