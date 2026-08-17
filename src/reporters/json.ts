import type { ScanResult } from '../types/scanner.js';
import { worstStatus } from '../types/scanner.js';

export function renderJson(result: ScanResult): string {
  const payload = {
    version: result.version,
    target: result.target,
    mode: result.mode,
    duration: result.duration,
    score: result.score,
    risk: result.risk,
    summary: result.summary,
    findings: result.findings.map((f) => ({
      id: f.id,
      title: f.title,
      severity: f.severity,
      category: f.category,
      description: f.description,
      evidence: f.evidence,
      recommendation: f.recommendation,
      confidence: f.confidence,
    })),
    checks: result.checks.map((c) => ({
      id: c.id,
      title: c.title,
      status: worstStatus(c.items.map((i) => i.status)),
      items: c.items.map((i) => ({
        label: i.label,
        status: i.status,
        detail: i.detail,
      })),
      findings: c.findings.map((f) => f.id),
    })),
  };
  return JSON.stringify(payload, null, 2);
}
