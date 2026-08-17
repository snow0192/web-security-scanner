import { describe, expect, it } from 'vitest';

import { UrlError } from '../../src/utils/errors.js';
import {
  effectivePort,
  httpVariant,
  httpsVariant,
  isLocalAddress,
  isLocalhostHostname,
  isPrivateIp,
  isSameHostname,
  joinPath,
  parseTargetUrl,
} from '../../src/utils/url.js';

describe('parseTargetUrl', () => {
  it('accepts a valid https URL', () => {
    const url = parseTargetUrl('https://example.com/');
    expect(url.protocol).toBe('https:');
    expect(url.hostname).toBe('example.com');
  });

  it('accepts a valid http URL with port', () => {
    const url = parseTargetUrl('http://example.com:8080/path');
    expect(url.hostname).toBe('example.com');
    expect(url.port).toBe('8080');
  });

  it('rejects ftp URLs', () => {
    expect(() => parseTargetUrl('ftp://example.com')).toThrow(UrlError);
  });

  it('rejects file URLs', () => {
    expect(() => parseTargetUrl('file:///etc/passwd')).toThrow(UrlError);
  });

  it('rejects malformed URLs', () => {
    expect(() => parseTargetUrl('not a url')).toThrow(UrlError);
  });

  it('rejects URLs with credentials', () => {
    expect(() => parseTargetUrl('https://user:pass@example.com/')).toThrow(UrlError);
  });

  it('rejects empty input', () => {
    expect(() => parseTargetUrl('')).toThrow(UrlError);
  });
});

describe('isLocalhostHostname', () => {
  it('detects localhost', () => {
    expect(isLocalhostHostname('localhost')).toBe(true);
  });

  it('detects subdomain of localhost', () => {
    expect(isLocalhostHostname('app.localhost')).toBe(true);
  });

  it('detects loopback IPs', () => {
    expect(isLocalhostHostname('127.0.0.1')).toBe(true);
    expect(isLocalhostHostname('::1')).toBe(true);
  });

  it('rejects public hostnames', () => {
    expect(isLocalhostHostname('example.com')).toBe(false);
  });
});

describe('isPrivateIp', () => {
  it('detects 10/8', () => {
    expect(isPrivateIp('10.0.0.1')).toBe(true);
  });

  it('detects 172.16/12', () => {
    expect(isPrivateIp('172.16.0.1')).toBe(true);
    expect(isPrivateIp('172.31.255.255')).toBe(true);
    expect(isPrivateIp('172.32.0.1')).toBe(false);
  });

  it('detects 192.168/16', () => {
    expect(isPrivateIp('192.168.1.5')).toBe(true);
  });

  it('detects loopback as private', () => {
    expect(isPrivateIp('127.0.0.1')).toBe(true);
  });

  it('rejects public IPs', () => {
    expect(isPrivateIp('8.8.8.8')).toBe(false);
    expect(isPrivateIp('1.1.1.1')).toBe(false);
  });

  it('rejects non-IP strings', () => {
    expect(isPrivateIp('example.com')).toBe(false);
    expect(isPrivateIp('')).toBe(false);
  });

  it('detects IPv6 loopback and ULA', () => {
    expect(isPrivateIp('::1')).toBe(true);
    expect(isPrivateIp('fd00::1')).toBe(true);
  });

  it('rejects public IPv6', () => {
    expect(isPrivateIp('2001:4860:4860::8888')).toBe(false);
  });
});

describe('isLocalAddress', () => {
  it('returns true for localhost', async () => {
    expect(await isLocalAddress('localhost')).toBe(true);
  });

  it('returns true for loopback IP', async () => {
    expect(await isLocalAddress('127.0.0.1')).toBe(true);
  });

  it('returns true for private IP literal', async () => {
    expect(await isLocalAddress('192.168.1.10')).toBe(true);
  });

  it('returns false for public IP literal', async () => {
    expect(await isLocalAddress('8.8.8.8')).toBe(false);
  });

  it('returns false for unresolvable hostnames', async () => {
    expect(await isLocalAddress('definitely-not-a-real-host.invalid')).toBe(false);
  });
});

describe('URL helpers', () => {
  it('isSameHostname is case insensitive', () => {
    expect(isSameHostname(new URL('https://EXAMPLE.com/'), new URL('https://example.com/'))).toBe(
      true,
    );
    expect(isSameHostname(new URL('https://example.com/'), new URL('https://evil.com/'))).toBe(
      false,
    );
  });

  it('httpsVariant switches scheme and clears default port', () => {
    const v = httpsVariant(new URL('http://example.com/'));
    expect(v.protocol).toBe('https:');
    expect(v.port).toBe('');
  });

  it('httpsVariant keeps non-default ports', () => {
    const v = httpsVariant(new URL('http://example.com:8080/'));
    expect(v.protocol).toBe('https:');
    expect(v.port).toBe('8080');
  });

  it('httpVariant switches scheme and clears default port', () => {
    const v = httpVariant(new URL('https://example.com/'));
    expect(v.protocol).toBe('http:');
    expect(v.port).toBe('');
  });

  it('effectivePort returns 443 for https', () => {
    expect(effectivePort(new URL('https://example.com/'))).toBe(443);
  });

  it('effectivePort returns 80 for http', () => {
    expect(effectivePort(new URL('http://example.com/'))).toBe(80);
  });

  it('joinPath replaces the path', () => {
    const url = joinPath(new URL('https://example.com/app'), '/robots.txt');
    expect(url.pathname).toBe('/robots.txt');
    expect(url.search).toBe('');
  });
});
