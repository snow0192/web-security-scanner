import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';

import { UrlError } from './errors.js';

export function parseTargetUrl(input: string): URL {
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    throw new UrlError(`Invalid URL: ${input}`);
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new UrlError(`Unsupported protocol "${url.protocol}" - only http and https are allowed.`);
  }
  if (url.username !== '' || url.password !== '') {
    throw new UrlError('URLs containing credentials are not allowed.');
  }
  return url;
}

export function isLocalhostHostname(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  return (
    h === 'localhost' ||
    h.endsWith('.localhost') ||
    h === '127.0.0.1' ||
    h === '::1' ||
    h === '0.0.0.0'
  );
}

export function isPrivateIp(ip: string): boolean {
  const cleaned = ip.replace(/^\[|\]$/g, '');
  if (isIP(cleaned) === 4) {
    const parts = cleaned.split('.').map((p) => Number(p));
    if (parts.length !== 4 || parts.some((p) => Number.isNaN(p))) return false;
    const [a, b] = parts as [number, number, number, number];
    if (a === 10) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 0) return true;
    return false;
  }
  if (isIP(cleaned) === 6) {
    const lower = cleaned.toLowerCase();
    if (lower === '::1') return true;
    if (lower === '::') return true;
    if (lower.startsWith('fc') || lower.startsWith('fd')) return true;
    if (
      lower.startsWith('fe8') ||
      lower.startsWith('fe9') ||
      lower.startsWith('fea') ||
      lower.startsWith('feb')
    ) {
      return true;
    }
    return false;
  }
  return false;
}

export async function resolveHosts(hostname: string): Promise<string[]> {
  try {
    const result = await lookup(hostname, { all: true });
    return result.map((entry) => entry.address);
  } catch {
    return [];
  }
}

export async function isLocalAddress(hostname: string): Promise<boolean> {
  if (isLocalhostHostname(hostname)) return true;
  if (isIP(hostname.replace(/^\[|\]$/g, '')) !== 0) {
    return isPrivateIp(hostname);
  }
  const addresses = await resolveHosts(hostname);
  if (addresses.length === 0) return false;
  return addresses.every((address) => isPrivateIp(address));
}

export function isSameHostname(a: URL, b: URL): boolean {
  return a.hostname.toLowerCase() === b.hostname.toLowerCase();
}

export function sameHostAndPort(a: URL, b: URL): boolean {
  return (
    a.hostname.toLowerCase() === b.hostname.toLowerCase() && effectivePort(a) === effectivePort(b)
  );
}

export function effectivePort(url: URL): number {
  if (url.port !== '') return Number(url.port);
  return url.protocol === 'https:' ? 443 : 80;
}

export function httpsVariant(url: URL): URL {
  const copy = new URL(url.href);
  copy.protocol = 'https:';
  if (effectivePort(url) === 80) {
    copy.port = '';
  }
  return copy;
}

export function httpVariant(url: URL): URL {
  const copy = new URL(url.href);
  copy.protocol = 'http:';
  if (effectivePort(url) === 443) {
    copy.port = '';
  }
  return copy;
}

export function originOf(url: URL): string {
  return url.origin;
}

export function joinPath(base: URL, path: string): URL {
  const copy = new URL(base.href);
  copy.pathname = path;
  copy.search = '';
  copy.hash = '';
  return copy;
}

export function childPath(base: URL, name: string): URL {
  const copy = new URL(base.href);
  const basePath = copy.pathname.endsWith('/') ? copy.pathname : `${copy.pathname}/`;
  copy.pathname = `${basePath}${name}`;
  copy.search = '';
  copy.hash = '';
  return copy;
}
