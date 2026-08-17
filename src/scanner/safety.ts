import type { ScanMode } from '../types/scanner.js';
import { ScanError } from '../utils/errors.js';
import { SENSITIVE_HEADER_NAMES } from '../utils/masking.js';

export const DEFAULT_USER_AGENT = 'websec/1.0.0 (authorized security scanning only)';

export const NEVER_ALLOWED_METHODS = new Set([
  'POST',
  'PATCH',
  'DELETE',
  'CONNECT',
  'PROPFIND',
  'MKCOL',
  'MERGE',
]);

export function assertSafeMethod(method: string, mode: ScanMode): void {
  const m = method.toUpperCase();
  if (m === 'GET' || m === 'HEAD' || m === 'OPTIONS') return;
  if (m === 'TRACE' || m === 'PUT') {
    if (mode !== 'lab') {
      throw new ScanError(`Method ${method} requires lab mode and is never sent outside of it.`);
    }
    return;
  }
  if (NEVER_ALLOWED_METHODS.has(m)) {
    throw new ScanError(`Destructive method ${method} is never allowed by the scanner.`);
  }
}

export function assertSafeUrl(url: URL): void {
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new ScanError(`Refusing to request unsupported protocol "${url.protocol}".`);
  }
  if (url.username !== '' || url.password !== '') {
    throw new ScanError('Refusing to request a URL containing credentials.');
  }
}

export function sanitizeRequestHeaders(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(headers)) {
    if (SENSITIVE_HEADER_NAMES.has(name.toLowerCase())) {
      continue;
    }
    out[name] = value;
  }
  return out;
}
