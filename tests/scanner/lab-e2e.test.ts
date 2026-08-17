import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { hasRelevantFindings, scan } from '../../src/scanner/scanner.js';
import { scanOptions } from '../helpers/scan.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const LAB_SERVER = join(ROOT, 'examples', 'vulnerable-site', 'server.mjs');

let port = 3100;
let labUrl = '';
let child: ReturnType<typeof spawn> | null = null;

async function waitForServer(url: string, tries = 50): Promise<void> {
  for (let i = 0; i < tries; i++) {
    try {
      const response = await fetch(url);
      if (response.ok) return;
    } catch {
      // not up yet
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error('Lab server did not start in time');
}

beforeAll(async () => {
  port = 3100 + Math.floor(Math.random() * 1000);
  labUrl = `http://localhost:${port}`;
  child = spawn(process.execPath, [LAB_SERVER], {
    env: { ...process.env, PORT: String(port) },
    stdio: 'ignore',
  });
  await waitForServer(labUrl);
}, 30000);

afterAll(async () => {
  if (child !== null) {
    child.kill();
  }
});

const LAB_OPTIONS = scanOptions({ mode: 'lab', maxRequests: 200 });

describe('E2E: lab site /secure', () => {
  it('scores high and finds no relevant issues', async () => {
    const result = await scan(`${labUrl}/secure`, LAB_OPTIONS);
    expect(result.score).toBeGreaterThanOrEqual(90);
    expect(result.risk).toBe('EXCELLENT');
    expect(hasRelevantFindings(result)).toBe(false);
    const ids = result.findings.map((f) => f.id);
    expect(ids).toContain('missing-security-txt');
  });
});

describe('E2E: lab site /insecure', () => {
  it('scores low and finds the configured vulnerabilities', async () => {
    const result = await scan(`${labUrl}/insecure`, LAB_OPTIONS);
    expect(result.score).toBeLessThan(60);
    const ids = result.findings.map((f) => f.id);
    for (const expected of [
      'missing-csp',
      'missing-xfo',
      'cookie-missing-secure',
      'cookie-missing-httponly',
      'cors-reflected-origin-credentials',
      'trace-enabled',
      'put-enabled',
      'form-no-csrf',
      'form-insecure-action',
      'server-version-disclosure',
      'framework-disclosure',
      'verbose-error-stack-trace',
    ]) {
      expect(ids).toContain(expected);
    }
  });

  it('produces different results than /secure', async () => {
    const secure = await scan(`${labUrl}/secure`, LAB_OPTIONS);
    const insecure = await scan(`${labUrl}/insecure`, LAB_OPTIONS);
    expect(insecure.findings.length).toBeGreaterThan(secure.findings.length * 4);
    expect(insecure.score).toBeLessThan(secure.score);
  });
});

describe('E2E: lab site origin root', () => {
  it('finds the intentionally vulnerable endpoints', async () => {
    const result = await scan(labUrl, LAB_OPTIONS);
    const ids = result.findings.map((f) => f.id);
    for (const expected of [
      'cors-wildcard-with-credentials',
      'cookie-samesite-none-without-secure',
      'cookie-broad-domain',
      'debug-endpoint-exposed',
      'directory-listing-enabled',
      'verbose-error-db-details',
      'verbose-error-stack-trace',
      'server-version-disclosure',
    ]) {
      expect(ids).toContain(expected);
    }
  });

  it('tags lab endpoint findings with their paths', async () => {
    const result = await scan(labUrl, LAB_OPTIONS);
    const debugFinding = result.findings.find((f) => f.id === 'debug-endpoint-exposed');
    expect(debugFinding?.evidence).toContain('[/debug]');
  });
});

describe('E2E: modes', () => {
  it('passive mode only analyzes the received response', async () => {
    const passive = await scan(`${labUrl}/insecure`, scanOptions({ mode: 'passive' }));
    const safe = await scan(`${labUrl}/insecure`, scanOptions({ mode: 'safe' }));
    expect(passive.summary.requests).toBeLessThan(safe.summary.requests);
    expect(passive.findings.some((f) => f.id === 'cors-reflected-origin-credentials')).toBe(false);
  });

  it('safe mode finds reflection and methods issues', async () => {
    const result = await scan(`${labUrl}/insecure`, scanOptions({ mode: 'safe' }));
    const ids = result.findings.map((f) => f.id);
    expect(ids).toContain('cors-reflected-origin-credentials');
    expect(ids).toContain('unsafe-methods-allowed');
  });

  it('lab mode adds trace and put probes', async () => {
    const safe = await scan(`${labUrl}/insecure`, scanOptions({ mode: 'safe' }));
    const lab = await scan(`${labUrl}/insecure`, scanOptions({ mode: 'lab' }));
    expect(lab.findings.some((f) => f.id === 'trace-enabled')).toBe(true);
    expect(safe.findings.some((f) => f.id === 'trace-enabled')).toBe(false);
  });
});
