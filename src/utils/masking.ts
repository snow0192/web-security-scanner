export const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
  'x-access-token',
  'x-aws-request-id',
  'x-amz-security-token',
]);

export function maskHeaderValue(name: string, value: string): string {
  return SENSITIVE_HEADER_NAMES.has(name.toLowerCase()) ? '********' : value;
}

export function maskCookieValue(cookie: string): string {
  const firstEq = cookie.indexOf('=');
  if (firstEq <= 0) return '********';
  const name = cookie.slice(0, firstEq).trim();
  const rest = cookie.slice(firstEq + 1);
  const attributes = rest.split(';').slice(1).join(';').trim();
  const masked = `${name}=********`;
  return attributes === '' ? masked : `${masked}; ${attributes}`;
}

export function redactUrl(input: string): string {
  try {
    const url = new URL(input);
    url.username = '';
    url.password = '';
    return url.href;
  } catch {
    return input;
  }
}

export function truncate(text: string, max = 300): string {
  if (text.length <= max) return text;
  return `${text.slice(0, max)}...`;
}

export function randomHex(length: number): string {
  let out = '';
  for (let i = 0; i < length; i++) {
    out += Math.floor(Math.random() * 16).toString(16);
  }
  return out;
}
