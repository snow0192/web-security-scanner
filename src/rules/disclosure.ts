import type { Finding } from '../types/scanner.js';
import { makeFinding } from './registry.js';

const VERSION_PATTERN = /\d+\.\d+(?:\.\d+)?/;
const INTERNAL_DISCLOSURE_HEADERS = new Set([
  'x-aspnet-version',
  'x-generator',
  'x-drupal-cache',
  'x-runtime',
  'x-server-name',
  'x-served-by',
  'x-aspnet-mvc-version',
  'x-request-id',
]);

export interface DisclosureAnalysis {
  findings: Finding[];
}

export function analyzeDisclosureHeaders(headers: Headers): DisclosureAnalysis {
  const findings: Finding[] = [];

  const server = headers.get('server');
  if (server !== null && server.trim() !== '') {
    if (VERSION_PATTERN.test(server)) {
      findings.push(
        makeFinding('server-version-disclosure', `Server: ${server.trim()}`, {
          confidence: 95,
        }),
      );
    } else {
      findings.push(makeFinding('server-header-disclosure', `Server: ${server.trim()}`));
    }
  }

  const poweredBy = headers.get('x-powered-by');
  if (poweredBy !== null && poweredBy.trim() !== '') {
    findings.push(makeFinding('framework-disclosure', `X-Powered-By: ${poweredBy.trim()}`));
  }

  const internal: string[] = [];
  for (const name of INTERNAL_DISCLOSURE_HEADERS) {
    const value = headers.get(name);
    if (value !== null && value.trim() !== '') {
      internal.push(`${name}: ${value.trim()}`);
    }
  }
  if (internal.length > 0) {
    findings.push(makeFinding('internal-header-disclosure', internal.join(' | ')));
  }

  const via = headers.get('via');
  if (via !== null && via.trim() !== '') {
    findings.push(
      makeFinding('internal-header-disclosure', `Via: ${via.trim()}`, {
        title: 'Proxy infrastructure disclosed',
      }),
    );
  }

  return { findings };
}
