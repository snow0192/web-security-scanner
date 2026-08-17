import http from 'node:http';
import https from 'node:https';
import type { TlsInspection } from '../utils/tls.js';
import { inspectTls } from '../utils/tls.js';
import { ScanError, TimeoutError } from '../utils/errors.js';
import { redactUrl } from '../utils/masking.js';
import { effectivePort } from '../utils/url.js';
import type { ScanMode } from '../types/scanner.js';
import { Agent } from 'undici';
import { RateLimiter } from './rate-limit.js';
import { assertSafeUrl, sanitizeRequestHeaders } from './safety.js';

export interface RequestOptions {
  method?: string;
  headers?: Record<string, string>;
  followRedirects?: boolean;
}

export interface RedirectHop {
  url: string;
  status: number;
  setCookies: string[];
}

export interface HttpResult {
  ok: boolean;
  url: string;
  status: number;
  statusText: string;
  headers: Headers;
  body: string;
  bodyTruncated: boolean;
  chain: RedirectHop[];
  loopDetected: boolean;
  chainExhausted: boolean;
  durationMs: number;
  error: string | null;
  tls: TlsInspection | null;
}

export interface HttpClientOptions {
  timeoutMs: number;
  maxRedirects: number;
  minRequestIntervalMs: number;
  maxRequests: number;
  userAgent: string;
  mode: ScanMode;
}

const MAX_BODY_BYTES = 262144;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

// TLS verification is performed separately by the TLS inspection check; the
// HTTP layer must be able to reach hosts with self-signed or invalid
// certificates so the scan can report on them.
const INSECURE_AGENT = new Agent({ connect: { rejectUnauthorized: false } });

// undici's fetch rejects TRACE requests, so the lab TRACE probe uses a raw
// socket request instead.
function rawRequest(
  url: URL,
  method: string,
  headers: Record<string, string>,
  timeoutMs: number,
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const client = url.protocol === 'https:' ? https : http;
    const req = client.request(
      url,
      {
        method,
        headers,
        rejectUnauthorized: false,
      },
      (res) => {
        const chunks: Buffer[] = [];
        let total = 0;
        let truncated = false;
        res.on('data', (chunk: Buffer) => {
          total += chunk.length;
          if (total > MAX_BODY_BYTES) {
            if (!truncated) {
              truncated = true;
              res.destroy();
            }
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') });
        });
        res.on('error', (err) => reject(err));
      },
    );
    req.setTimeout(timeoutMs, () => {
      req.destroy(
        new TimeoutError(`Request timed out after ${timeoutMs}ms: ${redactUrl(url.href)}`),
      );
    });
    req.on('error', (err) => reject(err));
    req.end();
  });
}

function isRedirect(status: number): boolean {
  return REDIRECT_STATUSES.has(status);
}

function getSetCookies(headers: Headers): string[] {
  if (typeof headers.getSetCookie === 'function') {
    return headers.getSetCookie();
  }
  const raw = headers.get('set-cookie');
  return raw === null ? [] : [raw];
}

async function readBody(response: Response): Promise<{ body: string; truncated: boolean }> {
  if (response.body === null) {
    return { body: '', truncated: false };
  }
  const reader = response.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  let truncated = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(Buffer.from(value));
    total += value.byteLength;
    if (total > MAX_BODY_BYTES) {
      truncated = true;
      await reader.cancel();
      break;
    }
  }
  const body = Buffer.concat(chunks).toString('utf8');
  if (truncated) {
    return { body: body.slice(0, MAX_BODY_BYTES), truncated };
  }
  return { body, truncated };
}

export class HttpClient {
  private readonly limiter: RateLimiter;
  private readonly tlsCache = new Map<string, TlsInspection>();

  constructor(private readonly options: HttpClientOptions) {
    this.limiter = new RateLimiter(options.minRequestIntervalMs, options.maxRequests);
  }

  get requests(): number {
    return this.limiter.requests;
  }

  async fetch(input: string | URL, requestOptions?: RequestOptions): Promise<HttpResult> {
    let url: URL;
    try {
      url = input instanceof URL ? input : new URL(input);
    } catch {
      throw new ScanError(`Invalid request URL: ${input}`);
    }
    assertSafeUrl(url);

    const method = (requestOptions?.method ?? 'GET').toUpperCase();

    const headers = sanitizeRequestHeaders({
      'User-Agent': this.options.userAgent,
      Accept: '*/*',
      ...requestOptions?.headers,
    });

    if (method === 'TRACE' || method === 'CONNECT') {
      await this.limiter.acquire();
      const raw = await rawRequest(url, method, headers, this.options.timeoutMs).catch(
        (err: unknown) => {
          throw new ScanError(
            `Request failed for ${redactUrl(url.href)}: ${err instanceof Error ? err.message : String(err)}`,
          );
        },
      );
      const rawHeaders = new Headers();
      let tls: TlsInspection | null = null;
      if (url.protocol === 'https:') {
        const key = `${url.hostname}:${effectivePort(url)}`;
        const cached = this.tlsCache.get(key);
        tls =
          cached ?? (await inspectTls(url.hostname, effectivePort(url), this.options.timeoutMs));
        if (cached === undefined) this.tlsCache.set(key, tls);
      }
      return {
        ok: raw.status >= 200 && raw.status < 300,
        url: url.href,
        status: raw.status,
        statusText: '',
        headers: rawHeaders,
        body: raw.body,
        bodyTruncated: false,
        chain: [{ url: url.href, status: raw.status, setCookies: [] }],
        loopDetected: false,
        chainExhausted: false,
        durationMs: 0,
        error: null,
        tls,
      };
    }

    let current = url.href;
    const chain: RedirectHop[] = [];
    const visited = new Set<string>([current]);
    let loopDetected = false;
    let chainExhausted = false;
    let response: Response | null = null;
    const started = performance.now();

    for (let i = 0; i <= this.options.maxRedirects; i++) {
      await this.limiter.acquire();
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.options.timeoutMs);
      try {
        response = await fetch(current, {
          method,
          headers,
          redirect: 'manual',
          signal: controller.signal,
          dispatcher: INSECURE_AGENT,
        });
      } catch (err) {
        clearTimeout(timer);
        if (err instanceof Error && err.name === 'AbortError') {
          throw new TimeoutError(
            `Request timed out after ${this.options.timeoutMs}ms: ${redactUrl(current)}`,
          );
        }
        throw new ScanError(
          `Request failed for ${redactUrl(current)}: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
      clearTimeout(timer);

      chain.push({
        url: current,
        status: response.status,
        setCookies: getSetCookies(response.headers),
      });

      if (requestOptions?.followRedirects === false || !isRedirect(response.status)) {
        break;
      }
      const location = response.headers.get('location');
      if (location === null) break;

      let next: URL;
      try {
        next = new URL(location, current);
      } catch {
        break;
      }
      assertSafeUrl(next);

      if (visited.has(next.href)) {
        loopDetected = true;
        break;
      }
      if (visited.size > this.options.maxRedirects) {
        chainExhausted = true;
        break;
      }
      visited.add(next.href);
      current = next.href;
    }

    if (response === null) {
      throw new ScanError(`No response received from ${redactUrl(url.href)}`);
    }

    const { body, truncated } = await readBody(response);
    const finalUrl = new URL(current);

    let tls: TlsInspection | null = null;
    if (finalUrl.protocol === 'https:') {
      const key = `${finalUrl.hostname}:${effectivePort(finalUrl)}`;
      const cached = this.tlsCache.get(key);
      if (cached) {
        tls = cached;
      } else {
        tls = await inspectTls(finalUrl.hostname, effectivePort(finalUrl), this.options.timeoutMs);
        this.tlsCache.set(key, tls);
      }
    }

    return {
      ok: response.ok,
      url: finalUrl.href,
      status: response.status,
      statusText: response.statusText,
      headers: response.headers,
      body,
      bodyTruncated: truncated,
      chain,
      loopDetected,
      chainExhausted,
      durationMs: performance.now() - started,
      error: null,
      tls,
    };
  }
}
