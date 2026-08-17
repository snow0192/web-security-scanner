import type { Finding, FindingCategory, Risk, Severity } from '../types/scanner.js';

const SEVERITY_DEDUCTION: Record<Severity, number> = {
  INFO: 1,
  LOW: 5,
  MEDIUM: 12,
  HIGH: 25,
  CRITICAL: 40,
};

const CATEGORY_IMPACT: Record<FindingCategory, number> = {
  headers: 1.0,
  cookies: 1.1,
  cors: 1.1,
  redirects: 1.0,
  tls: 1.2,
  disclosure: 0.7,
  errors: 1.1,
  methods: 0.9,
  forms: 1.0,
  misc: 0.7,
};

const RISK_BANDS: Array<[number, Risk]> = [
  [90, 'EXCELLENT'],
  [75, 'GOOD'],
  [60, 'FAIR'],
  [40, 'WEAK'],
  [0, 'CRITICAL'],
];

export function riskForScore(score: number): Risk {
  for (const [threshold, risk] of RISK_BANDS) {
    if (score >= threshold) return risk;
  }
  return 'CRITICAL';
}

export function computeScore(findings: Finding[]): { score: number; risk: Risk } {
  let deduction = 0;
  for (const finding of findings) {
    const severity = SEVERITY_DEDUCTION[finding.severity] ?? 0;
    const confidence = Math.min(100, Math.max(0, finding.confidence)) / 100;
    const impact = CATEGORY_IMPACT[finding.category] ?? 1.0;
    deduction += severity * confidence * impact;
  }
  const score = Math.max(0, Math.min(100, Math.round(100 - deduction)));
  return { score, risk: riskForScore(score) };
}
