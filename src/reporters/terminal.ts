import type { CheckItem, Finding, ScanResult } from '../types/scanner.js';
import { severityRank } from '../types/scanner.js';
import { formatDuration } from '../utils/timing.js';
import type { RuleMeta } from '../rules/registry.js';
import { modeLabel } from '../scanner/scanner.js';

const LINE = '─'.repeat(40);

export interface TerminalOptions {
  color: boolean;
  verbose: boolean;
  quiet: boolean;
}

interface Palette {
  reset: string;
  bold: string;
  dim: string;
  green: string;
  yellow: string;
  red: string;
  cyan: string;
}

const COLOR_CODES: Palette = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  red: '\x1b[31m',
  cyan: '\x1b[36m',
};

const NO_COLOR: Palette = {
  reset: '',
  bold: '',
  dim: '',
  green: '',
  yellow: '',
  red: '',
  cyan: '',
};

function paint(text: string, code: keyof Palette, enabled: boolean): string {
  const palette = enabled ? COLOR_CODES : NO_COLOR;
  return `${palette[code]}${text}${enabled ? palette.reset : ''}`;
}

const SYMBOLS = {
  passed: '✓',
  warning: '⚠',
  failed: '✗',
  info: 'ℹ',
  skipped: '○',
};

const SYMBOL_COLORS: Record<CheckItem['status'], keyof Palette> = {
  passed: 'green',
  warning: 'yellow',
  failed: 'red',
  info: 'cyan',
  skipped: 'dim',
};

export function itemLine(item: CheckItem, opts: TerminalOptions): string {
  const symbol = SYMBOLS[item.status];
  const colored = paint(symbol, SYMBOL_COLORS[item.status], opts.color);
  const label = paint(item.label, 'bold', opts.color);
  const detail =
    item.detail !== undefined && (opts.verbose || item.status !== 'passed')
      ? ` ${paint(item.detail, 'dim', opts.color)}`
      : '';
  return `${colored} ${label}${detail}`;
}

export function renderScanReport(result: ScanResult, opts: TerminalOptions): string {
  const out: string[] = [];

  if (opts.quiet) {
    out.push(`Score: ${result.score}/100 (${result.risk}) - ${result.findings.length} finding(s)`);
    return out.join('\n');
  }

  out.push(paint('WEB SECURITY SCANNER', 'bold', opts.color));
  out.push(LINE);
  out.push('');
  out.push(`Target: ${result.target}`);
  out.push(`Mode: ${modeLabel(result.mode)}`);
  out.push(`Version: ${result.version}`);
  out.push('');

  for (const check of result.checks) {
    const statusColor = (() => {
      const worst = check.items.some((i) => i.status === 'failed')
        ? 'red'
        : check.items.some((i) => i.status === 'warning')
          ? 'yellow'
          : 'green';
      return worst;
    })();
    out.push(paint(check.title, statusColor, opts.color));
    for (const item of check.items) {
      out.push(`  ${itemLine(item, opts)}`);
    }
    if (opts.verbose) {
      out.push(
        `  ${paint(`(check completed in ${formatDuration(check.durationMs)})`, 'dim', opts.color)}`,
      );
    }
    out.push('');
  }

  out.push('SECURITY FINDINGS');
  if (result.findings.length === 0) {
    out.push(paint('  No security findings detected', 'green', opts.color));
  } else {
    const sorted = [...result.findings].sort(
      (a, b) => severityRank(b.severity) - severityRank(a.severity),
    );
    for (const finding of sorted) {
      const label = finding.severity.padEnd(10);
      const colored = paint(label, severityColor(finding), opts.color);
      out.push(`  ${colored}${finding.title}`);
      if (opts.verbose) {
        out.push(`  ${paint(`    evidence: ${finding.evidence}`, 'dim', opts.color)}`);
        out.push(
          `    ${paint(`[${finding.id}] confidence ${finding.confidence}%`, 'dim', opts.color)}`,
        );
      }
    }
  }
  out.push('');
  out.push(LINE);
  out.push('');

  out.push(`Score: ${paint(String(result.score), 'bold', opts.color)}/100`);
  out.push(`Risk: ${paint(result.risk, 'bold', opts.color)}`);
  out.push('');
  out.push(`${result.summary.passed} check(s) passed`);
  out.push(`${result.summary.warnings} warning(s)`);
  if (result.summary.failures > 0) {
    out.push(`${result.summary.failures} failed`);
  }
  out.push(`${result.findings.length} finding(s)`);
  out.push('');
  if (opts.verbose) {
    out.push(`Requests: ${result.summary.requests}`);
    out.push('');
  }
  out.push(`Scan completed in ${formatDuration(result.duration)}`);
  return out.join('\n');
}

export function severityColor(finding: Finding): keyof Palette {
  switch (finding.severity) {
    case 'CRITICAL':
    case 'HIGH':
      return 'red';
    case 'MEDIUM':
      return 'yellow';
    default:
      return 'cyan';
  }
}

export function renderRules(rules: RuleMeta[], opts: TerminalOptions): string {
  const out: string[] = [];
  out.push(paint('WEBSEC RULES', 'bold', opts.color));
  out.push(LINE);
  out.push('');
  for (const rule of rules) {
    const label = paint(
      rule.severity.padEnd(10),
      severityColor({ severity: rule.severity } as Finding),
      opts.color,
    );
    out.push(`  ${label}${rule.title}`);
    out.push(
      `    ${paint(`[${rule.id}] ${rule.category} - confidence ${rule.confidence}%`, 'dim', opts.color)}`,
    );
  }
  out.push('');
  out.push(`${rules.length} rules`);
  return out.join('\n');
}

export function renderErrorBox(message: string): string {
  const out: string[] = [];
  out.push('ERROR');
  out.push(LINE);
  out.push(message);
  return out.join('\n');
}

export function renderLabBanner(): string {
  const out: string[] = [];
  out.push('LAB MODE');
  out.push(LINE);
  out.push('You are about to run active checks in LAB mode.');
  out.push('Only scan systems you own or have explicit authorization to test.');
  out.push('Additional probes are enabled for deliberately vulnerable lab targets.');
  return out.join('\n');
}
