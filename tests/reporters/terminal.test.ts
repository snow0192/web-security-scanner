import { describe, expect, it } from 'vitest';

import { renderScanReport } from '../../src/reporters/terminal.js';
import type { CheckResult, Finding, ScanResult } from '../../src/types/scanner.js';

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: 'missing-csp',
    title: 'Content Security Policy missing',
    severity: 'MEDIUM',
    category: 'headers',
    description: 'No CSP header',
    evidence: 'Content-Security-Policy header is not present',
    recommendation: 'Add a CSP',
    confidence: 95,
    ...overrides,
  };
}

function check(overrides: Partial<CheckResult> = {}): CheckResult {
  return {
    id: 'headers',
    title: 'SECURITY HEADERS',
    category: 'headers',
    items: [
      { label: 'Strict-Transport-Security', status: 'passed' },
      { label: 'Content-Security-Policy', status: 'warning' },
    ],
    findings: [],
    durationMs: 5,
    ...overrides,
  };
}

function result(overrides: Partial<ScanResult> = {}): ScanResult {
  return {
    version: '1.0.0',
    target: 'https://example.com',
    mode: 'safe',
    duration: 1420,
    score: 72,
    risk: 'FAIR',
    findings: [finding()],
    checks: [check()],
    summary: { checks: 1, passed: 1, warnings: 1, failures: 0, info: 0, findings: 1, requests: 6 },
    ...overrides,
  };
}

describe('renderScanReport', () => {
  it('includes the header block', () => {
    const output = renderScanReport(result(), { color: false, verbose: false, quiet: false });
    expect(output).toContain('WEB SECURITY SCANNER');
    expect(output).toContain('Target: https://example.com');
    expect(output).toContain('Mode: Passive + Safe Checks');
  });

  it('includes check sections and status symbols', () => {
    const output = renderScanReport(result(), { color: false, verbose: false, quiet: false });
    expect(output).toContain('SECURITY HEADERS');
    expect(output).toContain('✓');
    expect(output).toContain('⚠');
  });

  it('sorts findings by severity', () => {
    const res = result({
      findings: [
        finding({ id: 'a', title: 'Low finding', severity: 'LOW' }),
        finding({ id: 'b', title: 'High finding', severity: 'HIGH' }),
        finding({ id: 'c', title: 'Critical finding', severity: 'CRITICAL' }),
      ],
    });
    const output = renderScanReport(res, { color: false, verbose: false, quiet: false });
    const highIndex = output.indexOf('High finding');
    const criticalIndex = output.indexOf('Critical finding');
    const lowIndex = output.indexOf('Low finding');
    expect(criticalIndex).toBeLessThan(highIndex);
    expect(highIndex).toBeLessThan(lowIndex);
  });

  it('shows the score, risk and summary', () => {
    const output = renderScanReport(result(), { color: false, verbose: false, quiet: false });
    expect(output).toContain('Score: 72/100');
    expect(output).toContain('Risk: FAIR');
    expect(output).toContain('1 check(s) passed');
    expect(output).toContain('1 warning(s)');
    expect(output).toContain('1 finding(s)');
    expect(output).toContain('Scan completed in 1.42s');
  });

  it('uses the correct mode labels', () => {
    expect(
      renderScanReport(result({ mode: 'passive' }), { color: false, verbose: false, quiet: false }),
    ).toContain('Mode: Passive');
    expect(
      renderScanReport(result({ mode: 'lab' }), { color: false, verbose: false, quiet: false }),
    ).toContain('Mode: Lab (authorized environment)');
  });

  it('prints no ANSI codes when color is disabled', () => {
    const output = renderScanReport(result(), { color: false, verbose: false, quiet: false });
    expect(output).not.toContain('\x1b[');
  });

  it('prints ANSI codes when color is enabled', () => {
    const output = renderScanReport(result(), { color: true, verbose: false, quiet: false });
    expect(output).toContain('\x1b[');
  });

  it('prints evidence in verbose mode', () => {
    const output = renderScanReport(result(), { color: false, verbose: true, quiet: false });
    expect(output).toContain('Content-Security-Policy header is not present');
  });

  it('prints only the score line in quiet mode', () => {
    const output = renderScanReport(result(), { color: false, verbose: false, quiet: true });
    expect(output).toContain('Score: 72/100');
    expect(output).not.toContain('SECURITY HEADERS');
  });

  it('prints an empty findings message when no findings exist', () => {
    const output = renderScanReport(result({ findings: [] }), {
      color: false,
      verbose: false,
      quiet: false,
    });
    expect(output).toContain('No security findings detected');
  });
});
