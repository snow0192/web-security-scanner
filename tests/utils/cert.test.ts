import { describe, expect, it } from 'vitest';
import { X509Certificate } from 'node:crypto';

import {
  makeSelfSignedCert,
  selfSignedCertForLocalhost,
  expiredSelfSignedCert,
  certForOtherHostname,
} from '../helpers/cert.js';

describe('certificate generator', () => {
  it('generates a parseable certificate', () => {
    const pair = selfSignedCertForLocalhost();
    const parsed = new X509Certificate(pair.cert);
    expect(parsed.subject).toContain('CN=localhost');
    expect(parsed.validFrom).toBeTruthy();
    expect(parsed.validTo).toBeTruthy();
  });

  it('generates an expired certificate', () => {
    const pair = expiredSelfSignedCert();
    const parsed = new X509Certificate(pair.cert);
    expect(new Date(parsed.validTo).getTime()).toBeLessThan(Date.now());
  });

  it('generates a certificate for another hostname', () => {
    const pair = certForOtherHostname('evil.test');
    const parsed = new X509Certificate(pair.cert);
    expect(parsed.subject).toContain('CN=evil.test');
  });

  it('certificate validates for localhost', () => {
    const pair = selfSignedCertForLocalhost();
    const parsed = new X509Certificate(pair.cert);
    const result = parsed.checkHost('localhost');
    expect(result).toBe('localhost');
  });

  it('certificate does not validate for other hostnames', () => {
    const pair = selfSignedCertForLocalhost();
    const parsed = new X509Certificate(pair.cert);
    const result = parsed.checkHost('evil.test');
    expect(result).toBeUndefined();
  });

  it('produces usable key material', () => {
    const pair = makeSelfSignedCert({
      commonName: 'test',
      notBefore: new Date(Date.now() - 1000),
      notAfter: new Date(Date.now() + 86400000),
    });
    expect(pair.key).toContain('BEGIN RSA PRIVATE KEY');
    expect(pair.cert).toContain('BEGIN CERTIFICATE');
  });
});
