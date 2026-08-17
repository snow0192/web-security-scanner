import type { Finding, FindingCategory, Severity } from '../types/scanner.js';

export interface RuleMeta {
  id: string;
  title: string;
  severity: Severity;
  category: FindingCategory;
  description: string;
  recommendation: string;
  confidence: number;
}

function def(
  id: string,
  severity: Severity,
  category: FindingCategory,
  title: string,
  description: string,
  recommendation: string,
  confidence: number,
): RuleMeta {
  return { id, severity, category, title, description, recommendation, confidence };
}

export const RULES: Record<string, RuleMeta> = {
  // --- Security headers ---
  'missing-hsts': def(
    'missing-hsts',
    'MEDIUM',
    'headers',
    'Strict-Transport-Security missing',
    'The Strict-Transport-Security header is not set. Browsers may use insecure HTTP connections to the site.',
    'Set Strict-Transport-Security with a long max-age (at least 31536000 seconds) and includeSubDomains.',
    95,
  ),
  'weak-hsts': def(
    'weak-hsts',
    'LOW',
    'headers',
    'Weak Strict-Transport-Security configuration',
    'The HSTS max-age is shorter than 180 days, reducing the protection period against protocol downgrade.',
    'Increase max-age to at least 31536000 seconds.',
    90,
  ),
  'hsts-no-includesubdomains': def(
    'hsts-no-includesubdomains',
    'LOW',
    'headers',
    'HSTS missing includeSubDomains',
    'Strict-Transport-Security is present but does not cover subdomains.',
    'Add the includeSubDomains directive to HSTS.',
    85,
  ),
  'missing-csp': def(
    'missing-csp',
    'MEDIUM',
    'headers',
    'Content Security Policy missing',
    'No Content-Security-Policy header was returned. The page lacks a defense-in-depth control against XSS and content injection.',
    'Implement a CSP that restricts script sources and default-src. Avoid unsafe-inline and unsafe-eval.',
    95,
  ),
  'weak-csp-unsafe-inline': def(
    'weak-csp-unsafe-inline',
    'MEDIUM',
    'headers',
    'CSP allows unsafe-inline',
    'The CSP permits inline scripts/styles via unsafe-inline, significantly weakening XSS protection.',
    'Use hashes or nonces for inline content instead of unsafe-inline.',
    90,
  ),
  'weak-csp-unsafe-eval': def(
    'weak-csp-unsafe-eval',
    'LOW',
    'headers',
    'CSP allows unsafe-eval',
    'The CSP permits eval() via unsafe-eval, weakening XSS protection.',
    'Remove unsafe-eval unless strictly required.',
    85,
  ),
  'weak-csp-wildcard': def(
    'weak-csp-wildcard',
    'LOW',
    'headers',
    'CSP uses wildcard sources',
    'The CSP uses wildcard or insecure (http) sources for scripts or default sources.',
    'Restrict CSP sources to explicit HTTPS origins.',
    80,
  ),
  'csp-missing-default-src': def(
    'csp-missing-default-src',
    'LOW',
    'headers',
    'CSP missing default-src',
    'The CSP does not define a default-src directive, leaving many source categories unrestricted.',
    'Add a default-src directive as a fallback for all source categories.',
    75,
  ),
  'missing-xcto': def(
    'missing-xcto',
    'LOW',
    'headers',
    'X-Content-Type-Options missing',
    'The X-Content-Type-Options header is not set, allowing MIME sniffing attacks.',
    'Set X-Content-Type-Options: nosniff.',
    95,
  ),
  'missing-xfo': def(
    'missing-xfo',
    'MEDIUM',
    'headers',
    'X-Frame-Options missing',
    'The X-Frame-Options header is not set and CSP frame-ancestors is not configured, leaving the page open to clickjacking.',
    'Set X-Frame-Options: DENY (or SAMEORIGIN) or configure CSP frame-ancestors.',
    90,
  ),
  'missing-referrer-policy': def(
    'missing-referrer-policy',
    'LOW',
    'headers',
    'Referrer-Policy missing',
    'The Referrer-Policy header is not set; the browser default may leak the full URL in the Referer header.',
    'Set Referrer-Policy, for example strict-origin-when-cross-origin.',
    85,
  ),
  'missing-permissions-policy': def(
    'missing-permissions-policy',
    'LOW',
    'headers',
    'Permissions-Policy missing',
    'The Permissions-Policy header is not set; browser features are enabled by default.',
    'Set Permissions-Policy to restrict camera, microphone, geolocation and other features.',
    70,
  ),
  'missing-cache-control': def(
    'missing-cache-control',
    'LOW',
    'headers',
    'Cache-Control missing on sensitive page',
    'The page contains forms or sensitive content but does not set Cache-Control.',
    'Set Cache-Control: no-store on sensitive pages.',
    75,
  ),
  'xcto-not-nosniff': def(
    'xcto-not-nosniff',
    'LOW',
    'headers',
    'X-Content-Type-Options not set to nosniff',
    'The X-Content-Type-Options header is present but not set to nosniff.',
    'Set X-Content-Type-Options: nosniff.',
    90,
  ),

  // --- Cookies ---
  'cookie-missing-secure': def(
    'cookie-missing-secure',
    'MEDIUM',
    'cookies',
    'Cookie missing Secure flag',
    'A cookie is sent without the Secure flag and may be transmitted over plain HTTP.',
    'Add the Secure attribute to all cookies.',
    95,
  ),
  'cookie-missing-httponly': def(
    'cookie-missing-httponly',
    'MEDIUM',
    'cookies',
    'Cookie missing HttpOnly flag',
    'A cookie is readable by JavaScript and may be exfiltrated through XSS.',
    'Add the HttpOnly attribute to all cookies that do not need client-side access.',
    95,
  ),
  'cookie-missing-samesite': def(
    'cookie-missing-samesite',
    'LOW',
    'cookies',
    'Cookie missing SameSite attribute',
    'A cookie is set without a SameSite attribute and may be sent on cross-site requests.',
    'Set SameSite=Lax (or Strict) on all cookies.',
    85,
  ),
  'cookie-samesite-none-without-secure': def(
    'cookie-samesite-none-without-secure',
    'HIGH',
    'cookies',
    'Cookie SameSite=None without Secure',
    'A cookie uses SameSite=None without the Secure flag; modern browsers reject it and it may be sent over HTTP.',
    'Always combine SameSite=None with Secure.',
    95,
  ),
  'cookie-broad-domain': def(
    'cookie-broad-domain',
    'LOW',
    'cookies',
    'Cookie domain scope too broad',
    'A cookie is scoped to a broad domain, affecting all subdomains.',
    'Scope cookies to the specific host that needs them.',
    80,
  ),
  'cookie-no-expiration': def(
    'cookie-no-expiration',
    'INFO',
    'cookies',
    'Cookie without expiration',
    'A cookie has no Max-Age or Expires attribute and becomes a session cookie.',
    'Set an explicit Max-Age or Expires when a persistent cookie is intended.',
    70,
  ),
  'cookie-name-flag-mismatch': def(
    'cookie-name-flag-mismatch',
    'LOW',
    'cookies',
    'Cookie prefix requires Secure',
    'A cookie uses the __Host- or __Secure- prefix without the Secure attribute, violating the prefix contract.',
    'Add Secure (and for __Host- also Path=/ and no Domain) to prefixed cookies.',
    90,
  ),

  // --- CORS ---
  'cors-wildcard': def(
    'cors-wildcard',
    'HIGH',
    'cors',
    'CORS wildcard configuration',
    'Access-Control-Allow-Origin is set to "*", allowing any origin to read responses.',
    'Restrict Access-Control-Allow-Origin to a specific trusted origin.',
    90,
  ),
  'cors-wildcard-with-credentials': def(
    'cors-wildcard-with-credentials',
    'HIGH',
    'cors',
    'CORS wildcard combined with credentials',
    'Access-Control-Allow-Origin: * is combined with Access-Control-Allow-Credentials: true, a configuration browsers reject but that indicates a dangerous CORS policy.',
    'Never combine wildcard origins with credentials. Use an explicit allowlist of origins.',
    95,
  ),
  'cors-reflected-origin': def(
    'cors-reflected-origin',
    'MEDIUM',
    'cors',
    'CORS reflects arbitrary origins',
    'The server reflects any Origin header in Access-Control-Allow-Origin, allowing arbitrary sites to read responses.',
    'Validate the Origin against an explicit allowlist before reflecting it.',
    90,
  ),
  'cors-reflected-origin-credentials': def(
    'cors-reflected-origin-credentials',
    'HIGH',
    'cors',
    'CORS reflects arbitrary origins with credentials',
    'The server reflects arbitrary Origin headers while allowing credentials, enabling cross-site data theft.',
    'Use an explicit allowlist of origins and never reflect untrusted origins with credentials.',
    95,
  ),
  'cors-credentialed-external-origin': def(
    'cors-credentialed-external-origin',
    'MEDIUM',
    'cors',
    'CORS allows external origin with credentials',
    'Access-Control-Allow-Origin lists an external origin together with Access-Control-Allow-Credentials: true.',
    'Only allow credentials for origins you control.',
    80,
  ),
  'cors-allow-credentials-without-origin': def(
    'cors-allow-credentials-without-origin',
    'LOW',
    'cors',
    'CORS credentials without origin restriction',
    'Access-Control-Allow-Credentials is true but Access-Control-Allow-Origin is not restricted.',
    'Combine credentials with an explicit allowed origin list.',
    75,
  ),
  'cors-wildcard-methods': def(
    'cors-wildcard-methods',
    'INFO',
    'cors',
    'CORS allows wildcard methods',
    'Access-Control-Allow-Methods uses a wildcard, advertising methods without explicit enumeration.',
    'List the exact HTTP methods the API accepts.',
    60,
  ),

  // --- Redirects / HTTPS ---
  'https-not-enabled': def(
    'https-not-enabled',
    'MEDIUM',
    'redirects',
    'HTTPS not enabled',
    'The target is served over plain HTTP. Traffic, including credentials and cookies, can be intercepted.',
    'Enable TLS on the server and redirect all HTTP traffic to HTTPS.',
    95,
  ),
  'missing-https-redirect': def(
    'missing-https-redirect',
    'MEDIUM',
    'redirects',
    'Missing HTTP to HTTPS redirect',
    'The site serves content over HTTP even though an HTTPS endpoint is available.',
    'Redirect all HTTP requests to their HTTPS equivalents.',
    90,
  ),
  'insecure-redirect': def(
    'insecure-redirect',
    'MEDIUM',
    'redirects',
    'Insecure redirect',
    'A redirect downgrades from HTTPS to plain HTTP, exposing the redirected request.',
    'Never redirect from HTTPS to HTTP.',
    90,
  ),
  'redirect-loop': def(
    'redirect-loop',
    'HIGH',
    'redirects',
    'Redirect loop detected',
    'The server redirects in a cycle; clients will never reach content.',
    'Fix the redirect chain so it terminates.',
    95,
  ),
  'redirect-chain-too-long': def(
    'redirect-chain-too-long',
    'LOW',
    'redirects',
    'Long redirect chain',
    'The redirect chain approaches the configured limit and may degrade performance.',
    'Reduce the number of redirects between the entry point and the final page.',
    70,
  ),
  'cross-host-redirect': def(
    'cross-host-redirect',
    'LOW',
    'redirects',
    'Cross-host redirect',
    'The target redirects to a different hostname. Verify the redirect target is trusted.',
    'Keep redirects on the same host when possible.',
    60,
  ),

  // --- TLS ---
  'certificate-expired': def(
    'certificate-expired',
    'HIGH',
    'tls',
    'TLS certificate expired',
    'The TLS certificate is expired and browsers will refuse to trust the connection.',
    'Renew the certificate immediately.',
    98,
  ),
  'certificate-hostname-mismatch': def(
    'certificate-hostname-mismatch',
    'HIGH',
    'tls',
    'TLS certificate hostname mismatch',
    'The TLS certificate is not valid for the requested hostname.',
    'Issue a certificate covering the exact hostname.',
    95,
  ),
  'certificate-self-signed': def(
    'certificate-self-signed',
    'LOW',
    'tls',
    'Self-signed TLS certificate',
    'The TLS certificate is self-signed and not trusted by clients.',
    'Use a certificate from a trusted public CA.',
    90,
  ),
  'certificate-untrusted': def(
    'certificate-untrusted',
    'LOW',
    'tls',
    'TLS certificate not trusted',
    'The TLS certificate chain cannot be verified against trusted roots.',
    'Install a certificate signed by a trusted CA.',
    85,
  ),
  'certificate-expiring-soon': def(
    'certificate-expiring-soon',
    'LOW',
    'tls',
    'TLS certificate expires soon',
    'The TLS certificate expires within 30 days.',
    'Renew the certificate before it expires.',
    95,
  ),
  'weak-tls-protocol': def(
    'weak-tls-protocol',
    'MEDIUM',
    'tls',
    'Weak TLS protocol version',
    'The server negotiates TLS 1.0 or 1.1, which are deprecated and vulnerable.',
    'Disable TLS 1.0/1.1 and require TLS 1.2 or newer.',
    90,
  ),

  // --- Information disclosure ---
  'server-header-disclosure': def(
    'server-header-disclosure',
    'LOW',
    'disclosure',
    'Server header exposed',
    'The Server header discloses the web server software.',
    'Remove or harden the Server header.',
    90,
  ),
  'server-version-disclosure': def(
    'server-version-disclosure',
    'LOW',
    'disclosure',
    'Server version disclosure',
    'The Server header exposes the exact software version, helping attackers target known vulnerabilities.',
    'Remove version information from the Server header.',
    92,
  ),
  'framework-disclosure': def(
    'framework-disclosure',
    'LOW',
    'disclosure',
    'Framework disclosure',
    'A header (such as X-Powered-By) discloses the framework or runtime in use.',
    'Disable framework identification headers.',
    90,
  ),
  'internal-header-disclosure': def(
    'internal-header-disclosure',
    'LOW',
    'disclosure',
    'Internal header disclosure',
    'Headers reveal internal software or infrastructure details.',
    'Remove internal headers from responses.',
    80,
  ),

  // --- Error handling ---
  'verbose-error-stack-trace': def(
    'verbose-error-stack-trace',
    'HIGH',
    'errors',
    'Verbose error reveals stack trace',
    'An error response exposes a stack trace, revealing code structure and file paths.',
    'Serve generic error pages and log details server-side only.',
    95,
  ),
  'verbose-error-internal-path': def(
    'verbose-error-internal-path',
    'MEDIUM',
    'errors',
    'Error response reveals internal paths',
    'An error response discloses internal filesystem paths.',
    'Remove path information from error pages.',
    90,
  ),
  'verbose-error-db-details': def(
    'verbose-error-db-details',
    'HIGH',
    'errors',
    'Error response reveals database details',
    'An error response exposes database error details that could aid SQL injection attacks.',
    'Hide database error messages from clients.',
    92,
  ),
  'verbose-error-details': def(
    'verbose-error-details',
    'LOW',
    'errors',
    'Verbose error page',
    'Error responses contain excessive technical detail.',
    'Return minimal, generic error messages.',
    70,
  ),
  'debug-endpoint-exposed': def(
    'debug-endpoint-exposed',
    'HIGH',
    'errors',
    'Debug endpoint exposed',
    'A debug endpoint is publicly reachable and reveals internal state.',
    'Disable debug endpoints in production.',
    90,
  ),

  // --- HTTP methods ---
  'unsafe-methods-allowed': def(
    'unsafe-methods-allowed',
    'LOW',
    'methods',
    'Unnecessary HTTP methods allowed',
    'The server advertises methods (TRACE, PUT, DELETE, PATCH) that are not required.',
    'Disable all methods except those actually used.',
    80,
  ),
  'trace-enabled': def(
    'trace-enabled',
    'MEDIUM',
    'methods',
    'TRACE method enabled',
    'The server answers TRACE requests, which can be abused for cross-site tracing.',
    'Disable the TRACE method.',
    90,
  ),
  'put-enabled': def(
    'put-enabled',
    'LOW',
    'methods',
    'PUT method enabled',
    'The server accepts PUT requests, which may allow content modification.',
    'Disable PUT unless the API requires it.',
    80,
  ),
  'options-disabled': def(
    'options-disabled',
    'INFO',
    'methods',
    'OPTIONS method disabled',
    'The server rejects OPTIONS requests, hindering API discovery and preflight handling.',
    'Allow OPTIONS on API endpoints.',
    60,
  ),

  // --- Forms ---
  'form-no-csrf': def(
    'form-no-csrf',
    'MEDIUM',
    'forms',
    'Form without CSRF protection',
    'A form is present without a CSRF token, leaving state-changing requests open to cross-site request forgery.',
    'Include a CSRF token in every state-changing form.',
    85,
  ),
  'form-insecure-action': def(
    'form-insecure-action',
    'MEDIUM',
    'forms',
    'Form submits over insecure transport',
    'A form action targets a plain HTTP URL, transmitting data in cleartext.',
    'Submit forms over HTTPS only.',
    90,
  ),

  // --- Misc ---
  'missing-security-txt': def(
    'missing-security-txt',
    'INFO',
    'misc',
    'security.txt not published',
    'No security.txt file was found at /.well-known/security.txt or /.security.txt.',
    'Publish a security.txt to define your security contact and disclosure policy.',
    80,
  ),
  'directory-listing-enabled': def(
    'directory-listing-enabled',
    'MEDIUM',
    'misc',
    'Directory listing enabled',
    'A web directory returns an index listing, exposing file names.',
    'Disable directory indexes on the web server.',
    90,
  ),
};

export function ruleMeta(id: string): RuleMeta {
  const meta = RULES[id];
  if (!meta) {
    throw new Error(`Unknown rule id: ${id}`);
  }
  return meta;
}

export function makeFinding(
  id: string,
  evidence: string,
  overrides?: Partial<
    Pick<Finding, 'title' | 'severity' | 'description' | 'recommendation' | 'confidence'>
  >,
): Finding {
  const meta = ruleMeta(id);
  return {
    id: meta.id,
    title: overrides?.title ?? meta.title,
    severity: overrides?.severity ?? meta.severity,
    category: meta.category,
    description: overrides?.description ?? meta.description,
    evidence: evidence === '' ? 'No evidence captured.' : evidence,
    recommendation: overrides?.recommendation ?? meta.recommendation,
    confidence: overrides?.confidence ?? meta.confidence,
  };
}

export function ruleList(): RuleMeta[] {
  return Object.values(RULES).sort((a, b) => {
    const rank = (s: Severity) =>
      s === 'INFO' ? 0 : s === 'LOW' ? 1 : s === 'MEDIUM' ? 2 : s === 'HIGH' ? 3 : 4;
    const diff = rank(b.severity) - rank(a.severity);
    return diff !== 0 ? diff : a.id.localeCompare(b.id);
  });
}
