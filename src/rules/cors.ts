import type { CheckStatus, Finding } from '../types/scanner.js';
import { makeFinding } from './registry.js';

export interface CorsAnalysis {
  status: CheckStatus;
  findings: Finding[];
}

export interface CorsInput {
  allowOrigin: string | null;
  allowCredentials: string | null;
  allowMethods: string | null;
  allowHeaders: string | null;
  reflectedOrigin: string | null;
  requestedOrigin: string | null;
}

export function analyzeCors(input: CorsInput): CorsAnalysis {
  const { allowOrigin, allowCredentials, allowMethods, reflectedOrigin, requestedOrigin } = input;
  const findings: Finding[] = [];
  let status: CheckStatus = 'passed';

  const credentials = allowCredentials?.trim().toLowerCase() === 'true';
  const wildcard = allowOrigin?.trim() === '*';
  const reflected =
    reflectedOrigin !== null && requestedOrigin !== null && reflectedOrigin === requestedOrigin;

  if (allowMethods?.trim() === '*') {
    findings.push(makeFinding('cors-wildcard-methods', 'Access-Control-Allow-Methods: *'));
    status = 'warning';
  }

  if (allowOrigin === null && allowCredentials === null) {
    return { status, findings };
  }

  if (wildcard && credentials) {
    findings.push(
      makeFinding(
        'cors-wildcard-with-credentials',
        `Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true`,
      ),
    );
    status = 'failed';
  } else if (wildcard) {
    findings.push(makeFinding('cors-wildcard', `Access-Control-Allow-Origin: *`));
    status = 'warning';
  } else if (reflected && credentials) {
    findings.push(
      makeFinding(
        'cors-reflected-origin-credentials',
        `Origin "${requestedOrigin}" is reflected with Access-Control-Allow-Credentials: true`,
      ),
    );
    status = 'failed';
  } else if (reflected) {
    findings.push(
      makeFinding(
        'cors-reflected-origin',
        `Origin "${requestedOrigin}" is reflected without allowlist validation`,
      ),
    );
    status = 'warning';
  } else if (credentials && allowOrigin !== null) {
    findings.push(
      makeFinding(
        'cors-credentialed-external-origin',
        `Access-Control-Allow-Origin: ${allowOrigin} with Access-Control-Allow-Credentials: true`,
      ),
    );
    status = 'warning';
  }

  if (credentials && allowOrigin === null) {
    findings.push(
      makeFinding(
        'cors-allow-credentials-without-origin',
        'Access-Control-Allow-Credentials: true without an Access-Control-Allow-Origin',
      ),
    );
    if (status === 'passed') status = 'warning';
  }

  return { status, findings };
}
