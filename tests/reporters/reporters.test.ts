import { describe, expect, it } from 'vitest';

import { renderJson } from '../../src/reporters/json.js';
import { renderSarif } from '../../src/reporters/sarif.js';
import type { Finding, ScanResult } from '../../src/types/scanner.js';

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: 'cookie-missing-secure',
    title: 'Cookie missing Secure flag',
    severity: 'MEDIUM',
    category: 'cookies',
    description: 'A cookie is sent without the Secure flag.',
    evidence: 'Cookie "session=********" is sent without the Secure flag',
    recommendation: 'Add the Secure attribute.',
    confidence: 95,
    ...overrides,
  };
}

function result(overrides: Partial<ScanResult> = {}): ScanResult {
  return {
    version: '1.0.0',
    target: 'https://example.com',
    mode: 'safe',
    duration: 182,
    score: 72,
    risk: 'FAIR',
    findings: [finding()],
    checks: [
      {
        id: 'cookies',
        title: 'COOKIES',
        category: 'cookies',
        items: [{ label: 'Secure', status: 'warning' }],
        findings: [finding()],
        durationMs: 3,
      },
    ],
    summary: { checks: 1, passed: 1, warnings: 1, failures: 0, info: 0, findings: 1, requests: 6 },
    ...overrides,
  };
}

describe('renderJson', () => {
  it('produces valid JSON', () => {
    const output = renderJson(result());
    expect(() => JSON.parse(output)).not.toThrow();
  });

  it('includes the required top-level fields', () => {
    const parsed = JSON.parse(renderJson(result())) as Record<string, unknown>;
    expect(parsed.version).toBe('1.0.0');
    expect(parsed.target).toBe('https://example.com');
    expect(parsed.mode).toBe('safe');
    expect(parsed.duration).toBe(182);
    expect(parsed.score).toBe(72);
    expect(parsed.risk).toBe('FAIR');
    expect(Array.isArray(parsed.findings)).toBe(true);
  });

  it('includes full finding objects', () => {
    const parsed = JSON.parse(renderJson(result())) as { findings: Finding[] };
    expect(parsed.findings[0]?.id).toBe('cookie-missing-secure');
    expect(parsed.findings[0]?.recommendation).toBeTruthy();
    expect(parsed.findings[0]?.confidence).toBe(95);
  });

  it('never includes raw cookie values', () => {
    const output = renderJson(result());
    expect(output).not.toContain('session=abc123');
  });

  it('includes check summaries', () => {
    const parsed = JSON.parse(renderJson(result())) as {
      checks: Array<{ id: string; status: string }>;
    };
    expect(parsed.checks[0]?.id).toBe('cookies');
    expect(parsed.checks[0]?.status).toBe('warning');
  });

  it('includes the summary block', () => {
    const parsed = JSON.parse(renderJson(result())) as { summary: { findings: number } };
    expect(parsed.summary.findings).toBe(1);
  });
});

describe('renderSarif', () => {
  it('produces valid SARIF 2.1.0', () => {
    const parsed = JSON.parse(renderSarif(result())) as {
      version: string;
      runs: Array<{ tool: { driver: { name: string } } }>;
    };
    expect(parsed.version).toBe('2.1.0');
    expect(parsed.runs[0]?.tool.driver.name).toBe('websec');
  });

  it('maps severities to SARIF levels', () => {
    const res = result({
      findings: [
        finding({ id: 'f1', severity: 'HIGH' }),
        finding({ id: 'f2', severity: 'MEDIUM' }),
        finding({ id: 'f3', severity: 'LOW' }),
        finding({ id: 'f4', severity: 'INFO' }),
      ],
    });
    const parsed = JSON.parse(renderSarif(res)) as {
      runs: Array<{ results: Array<{ ruleId: string; level: string }> }>;
    };
    const levels = Object.fromEntries(
      parsed.runs[0]?.results.map((r) => [r.ruleId, r.level]) ?? [],
    );
    expect(levels['f1']).toBe('error');
    expect(levels['f2']).toBe('warning');
    expect(levels['f3']).toBe('note');
    expect(levels['f4']).toBe('note');
  });

  it('declares the rules in the tool driver', () => {
    const res = result({ findings: [finding({ id: 'cookie-missing-secure' })] });
    const parsed = JSON.parse(renderSarif(res)) as {
      runs: Array<{ tool: { driver: { rules: Array<{ id: string }> } } }>;
    };
    const ids = parsed.runs[0]?.tool.driver.rules.map((r) => r.id);
    expect(ids).toContain('cookie-missing-secure');
  });

  it('includes locations for the target', () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const parsed = JSON.parse(renderSarif(result())) as any;
    const uri =
      parsed.runs?.[0]?.results?.[0]?.locations?.[0]?.physicalLocation.artifactLocation.uri;
    expect(uri).toBe('https://example.com');
  });

  it('includes security-severity properties', () => {
    const parsed = JSON.parse(renderSarif(result())) as {
      runs: Array<{ results: Array<{ properties: { 'security-severity': string } }> }>;
    };
    expect(parsed.runs[0]?.results[0]?.properties['security-severity']).toBe('6.5');
  });

  it('includes fingerprints for deduplication', () => {
    const parsed = JSON.parse(renderSarif(result())) as {
      runs: Array<{ results: Array<{ partialFingerprints: Record<string, string> }> }>;
    };
    const fingerprints = parsed.runs[0]?.results[0]?.partialFingerprints;
    expect(fingerprints?.primaryLocationLineHash).toMatch(/^[0-9a-f]{32}$/);
  });

  it('includes recommendation in result properties', () => {
    const parsed = JSON.parse(renderSarif(result())) as {
      runs: Array<{ results: Array<{ properties: { recommendation: string } }> }>;
    };
    expect(parsed.runs[0]?.results[0]?.properties.recommendation).toContain('Secure');
  });

  it('handles empty findings', () => {
    const output = renderSarif(result({ findings: [] }));
    const parsed = JSON.parse(output) as { runs: Array<{ results: unknown[] }> };
    expect(parsed.runs[0]?.results).toEqual([]);
  });
});
