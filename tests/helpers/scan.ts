import type { ScanOptions } from '../../src/types/scanner.js';

export function scanOptions(overrides: Partial<ScanOptions> = {}): ScanOptions {
  return {
    mode: 'safe',
    timeout: 5000,
    maxRedirects: 5,
    userAgent: 'websec-test/1.0',
    minRequestIntervalMs: 0,
    maxRequests: 100,
    ...overrides,
  };
}
