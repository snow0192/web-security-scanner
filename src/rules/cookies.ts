import type { Finding } from '../types/scanner.js';
import { makeFinding } from './registry.js';

export interface ParsedCookie {
  name: string;
  hasValue: boolean;
  valueLength: number;
  secure: boolean;
  httpOnly: boolean;
  sameSite: 'Strict' | 'Lax' | 'None' | null;
  domain: string | null;
  path: string | null;
  maxAge: string | null;
  expires: string | null;
  raw: string;
}

export function parseCookie(setCookieValue: string): ParsedCookie {
  const firstEq = setCookieValue.indexOf('=');
  if (firstEq <= 0) {
    return {
      name: setCookieValue.trim(),
      hasValue: false,
      valueLength: 0,
      secure: false,
      httpOnly: false,
      sameSite: null,
      domain: null,
      path: null,
      maxAge: null,
      expires: null,
      raw: setCookieValue,
    };
  }
  const name = setCookieValue.slice(0, firstEq).trim();
  const rest = setCookieValue.slice(firstEq + 1);
  const value = rest.split(';')[0] ?? '';
  const attributes = rest.split(';').slice(1);

  let secure = false;
  let httpOnly = false;
  let sameSite: ParsedCookie['sameSite'] = null;
  let domain: string | null = null;
  let path: string | null = null;
  let maxAge: string | null = null;
  let expires: string | null = null;

  for (const attr of attributes) {
    const trimmed = attr.trim();
    const [key, ...restParts] = trimmed.split('=');
    const keyLower = key?.trim().toLowerCase();
    const val = restParts.join('=').trim();
    switch (keyLower) {
      case 'secure':
        secure = true;
        break;
      case 'httponly':
        httpOnly = true;
        break;
      case 'samesite': {
        const v = val.toLowerCase();
        sameSite = v === 'strict' ? 'Strict' : v === 'lax' ? 'Lax' : v === 'none' ? 'None' : null;
        break;
      }
      case 'domain':
        domain = val;
        break;
      case 'path':
        path = val;
        break;
      case 'max-age':
        maxAge = val;
        break;
      case 'expires':
        expires = val;
        break;
    }
  }

  return {
    name,
    hasValue: true,
    valueLength: value.length,
    secure,
    httpOnly,
    sameSite,
    domain,
    path,
    maxAge,
    expires,
    raw: setCookieValue,
  };
}

export function analyzeCookie(cookie: ParsedCookie): Finding[] {
  const findings: Finding[] = [];
  const display = `${cookie.name}=********`;

  if (cookie.name.startsWith('__Host-') || cookie.name.startsWith('__Secure-')) {
    if (!cookie.secure) {
      findings.push(
        makeFinding(
          'cookie-name-flag-mismatch',
          `Cookie "${cookie.name}" uses a security prefix without the Secure flag`,
        ),
      );
    }
  }

  if (!cookie.secure) {
    findings.push(
      makeFinding('cookie-missing-secure', `Cookie "${display}" is sent without the Secure flag`),
    );
  }

  if (!cookie.httpOnly) {
    findings.push(
      makeFinding('cookie-missing-httponly', `Cookie "${display}" is readable by JavaScript`),
    );
  }

  if (cookie.sameSite === null) {
    findings.push(
      makeFinding('cookie-missing-samesite', `Cookie "${display}" has no SameSite attribute`),
    );
  } else if (cookie.sameSite === 'None' && !cookie.secure) {
    findings.push(
      makeFinding(
        'cookie-samesite-none-without-secure',
        `Cookie "${display}" uses SameSite=None without the Secure flag`,
      ),
    );
  }

  if (cookie.domain !== null && cookie.domain.startsWith('.')) {
    findings.push(
      makeFinding('cookie-broad-domain', `Cookie "${display}" scoped to domain "${cookie.domain}"`),
    );
  }

  if (cookie.maxAge === null && cookie.expires === null) {
    findings.push(
      makeFinding('cookie-no-expiration', `Cookie "${display}" has no Max-Age or Expires`),
    );
  }

  return findings;
}
