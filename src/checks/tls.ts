import type { CheckItem, Finding } from '../types/scanner.js';
import { makeFinding } from '../rules/registry.js';
import type { TlsInspection } from '../utils/tls.js';
import type { Check, CheckContext } from './context.js';

function tlsItems(inspection: TlsInspection): { items: CheckItem[]; findings: Finding[] } {
  const items: CheckItem[] = [];
  const findings: Finding[] = [];

  const protocol = inspection.protocol;
  items.push({
    label: 'TLS protocol',
    status:
      protocol === null
        ? 'info'
        : protocol === 'TLSv1' || protocol === 'TLSv1.1'
          ? 'warning'
          : 'passed',
    detail: protocol ?? 'Unknown',
  });
  if (protocol === 'TLSv1' || protocol === 'TLSv1.1') {
    findings.push(makeFinding('weak-tls-protocol', `Negotiated ${protocol}`));
  }

  const cert = inspection.cert;
  const validTo = cert ? cert.valid_to : null;
  if (inspection.expired) {
    items.push({
      label: 'Certificate validity',
      status: 'failed',
      detail: `Expired (${validTo ?? 'unknown'})`,
    });
    findings.push(
      makeFinding('certificate-expired', `Certificate valid until ${validTo ?? 'unknown'}`),
    );
  } else if (inspection.expiringSoon) {
    items.push({
      label: 'Certificate validity',
      status: 'warning',
      detail: `Expires soon (${validTo ?? 'unknown'})`,
    });
    findings.push(
      makeFinding('certificate-expiring-soon', `Certificate expires ${validTo ?? 'unknown'}`),
    );
  } else {
    items.push({
      label: 'Certificate validity',
      status: 'passed',
      detail: validTo ? `Valid until ${validTo}` : 'Valid',
    });
  }

  const subjectCn = cert?.subject?.CN ?? null;
  if (!inspection.hostnameMatch) {
    items.push({
      label: 'Hostname match',
      status: 'failed',
      detail: subjectCn ? `Certificate CN: ${subjectCn}` : 'Mismatch',
    });
    findings.push(
      makeFinding(
        'certificate-hostname-mismatch',
        `Certificate not valid for ${inspection.host} (CN: ${subjectCn ?? 'unknown'})`,
      ),
    );
  } else {
    items.push({ label: 'Hostname match', status: 'passed' });
  }

  if (inspection.trusted) {
    items.push({ label: 'Certificate trust', status: 'passed', detail: 'Chain verified' });
  } else {
    items.push({
      label: 'Certificate trust',
      status: 'warning',
      detail: inspection.certificateError ?? 'Not trusted',
    });
    if (inspection.selfSigned) {
      findings.push(
        makeFinding(
          'certificate-self-signed',
          `Self-signed certificate (CN: ${subjectCn ?? 'unknown'})`,
        ),
      );
    } else {
      findings.push(
        makeFinding(
          'certificate-untrusted',
          `Chain could not be verified: ${inspection.certificateError ?? 'unknown reason'}`,
        ),
      );
    }
  }

  return { items, findings };
}

export const tlsCheck: Check = async (ctx: CheckContext) => {
  const started = performance.now();
  const inspection = ctx.initial.tls ?? ctx.httpsProbe?.tls ?? null;

  if (inspection === null) {
    return {
      id: 'tls',
      title: 'TLS',
      category: 'tls',
      items: [
        { label: 'TLS', status: 'info', detail: 'No HTTPS connection observed' },
        { label: 'Certificate', status: 'skipped', detail: 'Requires HTTPS' },
      ],
      findings: [],
      durationMs: performance.now() - started,
    };
  }

  const { items, findings } = tlsItems(inspection);

  return {
    id: 'tls',
    title: 'TLS',
    category: 'tls',
    items,
    findings,
    durationMs: performance.now() - started,
  };
};
