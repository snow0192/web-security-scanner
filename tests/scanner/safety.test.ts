import { describe, expect, it } from 'vitest';

import { ScanError } from '../../src/utils/errors.js';
import {
  NEVER_ALLOWED_METHODS,
  assertSafeMethod,
  assertSafeUrl,
  sanitizeRequestHeaders,
} from '../../src/scanner/safety.js';

describe('assertSafeMethod', () => {
  it('allows GET, HEAD and OPTIONS in every mode', () => {
    for (const mode of ['passive', 'safe', 'lab'] as const) {
      expect(() => assertSafeMethod('GET', mode)).not.toThrow();
      expect(() => assertSafeMethod('head', mode)).not.toThrow();
      expect(() => assertSafeMethod('OPTIONS', mode)).not.toThrow();
    }
  });

  it('rejects TRACE outside lab mode', () => {
    expect(() => assertSafeMethod('TRACE', 'safe')).toThrow(ScanError);
    expect(() => assertSafeMethod('TRACE', 'passive')).toThrow(ScanError);
    expect(() => assertSafeMethod('TRACE', 'lab')).not.toThrow();
  });

  it('rejects PUT outside lab mode', () => {
    expect(() => assertSafeMethod('PUT', 'safe')).toThrow(ScanError);
    expect(() => assertSafeMethod('PUT', 'lab')).not.toThrow();
  });

  it('rejects destructive methods in every mode', () => {
    for (const method of [...NEVER_ALLOWED_METHODS]) {
      for (const mode of ['passive', 'safe', 'lab'] as const) {
        expect(() => assertSafeMethod(method, mode)).toThrow(ScanError);
      }
    }
  });

  it('rejects unknown methods', () => {
    expect(() => assertSafeMethod('PROPFIND', 'lab')).toThrow(ScanError);
  });
});

describe('assertSafeUrl', () => {
  it('allows http and https URLs', () => {
    expect(() => assertSafeUrl(new URL('https://example.com/'))).not.toThrow();
    expect(() => assertSafeUrl(new URL('http://example.com/'))).not.toThrow();
  });

  it('rejects non-http schemes', () => {
    expect(() => assertSafeUrl(new URL('ftp://example.com/'))).toThrow(ScanError);
    expect(() => assertSafeUrl(new URL('file:///etc/passwd'))).toThrow(ScanError);
    expect(() => assertSafeUrl(new URL('gopher://example.com/'))).toThrow(ScanError);
  });

  it('rejects URLs with credentials', () => {
    expect(() => assertSafeUrl(new URL('https://user:pass@example.com/'))).toThrow(ScanError);
  });
});

describe('sanitizeRequestHeaders', () => {
  it('strips sensitive headers', () => {
    const sanitized = sanitizeRequestHeaders({
      Authorization: 'Bearer secret',
      Cookie: 'session=1',
      'X-Api-Key': 'key',
      'User-Agent': 'test',
      Origin: 'https://example.com',
    });
    expect(sanitized.Authorization).toBeUndefined();
    expect(sanitized.Cookie).toBeUndefined();
    expect(sanitized['X-Api-Key']).toBeUndefined();
    expect(sanitized['User-Agent']).toBe('test');
    expect(sanitized.Origin).toBe('https://example.com');
  });

  it('handles case-insensitive header names', () => {
    const sanitized = sanitizeRequestHeaders({ authorization: 'Bearer x', host: 'x' });
    expect(sanitized.authorization).toBeUndefined();
    expect(sanitized.host).toBe('x');
  });
});
