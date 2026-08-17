import { createHash } from 'node:crypto';

import type { Finding, ScanResult } from '../types/scanner.js';
import { ruleList } from '../rules/registry.js';
import { VERSION } from '../version.js';

const SARIF_LEVEL: Record<Finding['severity'], 'error' | 'warning' | 'note'> = {
  INFO: 'note',
  LOW: 'note',
  MEDIUM: 'warning',
  HIGH: 'error',
  CRITICAL: 'error',
};

const SECURITY_SEVERITY: Record<Finding['severity'], string> = {
  INFO: '1.0',
  LOW: '3.1',
  MEDIUM: '6.5',
  HIGH: '8.1',
  CRITICAL: '9.8',
};

function fingerprint(ruleId: string, evidence: string): string {
  return createHash('sha256').update(`${ruleId}|${evidence}`).digest('hex').slice(0, 32);
}

export function renderSarif(result: ScanResult): string {
  const rules = ruleList().filter((rule) => result.findings.some((f) => f.id === rule.id));

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'websec',
            fullName: 'Web Security Scanner',
            version: VERSION,
            informationUri: 'https://github.com/websec/websec',
            semanticVersion: VERSION,
            rules: rules.map((rule) => ({
              id: rule.id,
              name: rule.title,
              shortDescription: { text: rule.title },
              fullDescription: { text: `${rule.description} ${rule.recommendation}` },
              defaultConfiguration: { level: SARIF_LEVEL[rule.severity] },
              properties: {
                category: rule.category,
                'security-severity': SECURITY_SEVERITY[rule.severity],
                confidence: rule.confidence,
                findingSeverity: rule.severity,
              },
            })),
          },
        },
        results: result.findings.map((finding) => ({
          ruleId: finding.id,
          level: SARIF_LEVEL[finding.severity],
          message: {
            text: `${finding.description} Evidence: ${finding.evidence} Recommendation: ${finding.recommendation}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: result.target },
                region: { startLine: 1 },
              },
            },
          ],
          partialFingerprints: {
            primaryLocationLineHash: fingerprint(finding.id, finding.evidence),
          },
          properties: {
            category: finding.category,
            'security-severity': SECURITY_SEVERITY[finding.severity],
            confidence: finding.confidence,
            findingSeverity: finding.severity,
            recommendation: finding.recommendation,
          },
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
