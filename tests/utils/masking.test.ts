import { describe, expect, it } from 'vitest';

import {
  SENSITIVE_HEADER_NAMES,
  maskCookieValue,
  maskHeaderValue,
  randomHex,
  redactUrl,
  truncate,
} from '../../src/utils/masking.js';

describe('maskCookieValue', () => {
  it('masks the value and keeps the name', () => {
    expect(maskCookieValue('session=abc123')).toBe('session=********');
  });

  it('keeps attributes', () => {
    expect(maskCookieValue('session=abc123; Path=/; HttpOnly')).toBe(
      'session=********; Path=/; HttpOnly',
    );
  });

  it('handles multiple attributes', () => {
    expect(maskCookieValue('id=5; Max-Age=3600; Domain=.example.com')).toBe(
      'id=********; Max-Age=3600; Domain=.example.com',
    );
  });

  it('never leaks the raw value', () => {
    const masked = maskCookieValue('auth=super-secret-token-xyz; HttpOnly');
    expect(masked).not.toContain('super-secret-token-xyz');
  });

  it('handles cookies without value', () => {
    expect(maskCookieValue('deleted=; Max-Age=0')).toBe('deleted=********; Max-Age=0');
  });

  it('handles empty input', () => {
    expect(maskCookieValue('')).toBe('********');
  });
});

describe('maskHeaderValue', () => {
  it('masks authorization headers', () => {
    expect(maskHeaderValue('Authorization', 'Bearer abc')).toBe('********');
  });

  it('masks cookie headers', () => {
    expect(maskHeaderValue('Cookie', 'session=1')).toBe('********');
  });

  it('masks api key headers', () => {
    expect(maskHeaderValue('x-api-key', 'secret')).toBe('********');
  });

  it('leaves benign headers untouched', () => {
    expect(maskHeaderValue('Server', 'nginx')).toBe('nginx');
  });
});

describe('SENSITIVE_HEADER_NAMES', () => {
  it('contains expected entries', () => {
    expect(SENSITIVE_HEADER_NAMES.has('authorization')).toBe(true);
    expect(SENSITIVE_HEADER_NAMES.has('set-cookie')).toBe(true);
  });
});

describe('redactUrl', () => {
  it('strips credentials', () => {
    expect(redactUrl('https://user:pass@example.com/path')).toBe('https://example.com/path');
  });

  it('keeps clean URLs unchanged', () => {
    expect(redactUrl('https://example.com/path')).toBe('https://example.com/path');
  });

  it('returns input on parse failure', () => {
    expect(redactUrl('garbage')).toBe('garbage');
  });
});

describe('truncate', () => {
  it('truncates long strings', () => {
    const result = truncate('x'.repeat(500), 10);
    expect(result.length).toBeLessThanOrEqual(13);
    expect(result.endsWith('...')).toBe(true);
  });

  it('keeps short strings', () => {
    expect(truncate('short', 10)).toBe('short');
  });
});

describe('randomHex', () => {
  it('produces hex of requested length', () => {
    const value = randomHex(8);
    expect(value).toMatch(/^[0-9a-f]{8}$/);
  });

  it('produces different values', () => {
    expect(randomHex(16)).not.toBe(randomHex(16));
  });
});
