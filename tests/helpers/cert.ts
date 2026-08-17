import crypto from 'node:crypto';

export interface CertPair {
  key: string;
  cert: string;
}

function derLength(length: number): number[] {
  if (length < 0x80) return [length];
  const bytes: number[] = [];
  let n = length;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return [0x80 | bytes.length, ...bytes];
}

function tlv(tag: number, content: Buffer): Buffer {
  return Buffer.from([tag, ...derLength(content.length), ...content]);
}

function derSequence(...parts: Buffer[]): Buffer {
  return tlv(0x30, Buffer.concat(parts));
}

function derSet(...parts: Buffer[]): Buffer {
  return tlv(0x31, Buffer.concat(parts));
}

function derInteger(value: bigint): Buffer {
  let hex = value.toString(16);
  if (hex.length % 2 !== 0) hex = `0${hex}`;
  if (hex === '0') hex = '00';
  let bytes = Buffer.from(hex, 'hex');
  if ((bytes[0] ?? 0) & 0x80) {
    bytes = Buffer.concat([Buffer.from([0x00]), bytes]);
  }
  return tlv(0x02, bytes);
}

function derOid(oid: number[]): Buffer {
  const body: number[] = [(oid[0] ?? 0) * 40 + (oid[1] ?? 0)];
  for (let i = 2; i < oid.length; i++) {
    let value = oid[i] ?? 0;
    const parts: number[] = [value & 0x7f];
    value >>= 7;
    while (value > 0) {
      parts.unshift(0x80 | (value & 0x7f));
      value >>= 7;
    }
    body.push(...parts);
  }
  return tlv(0x06, Buffer.from(body));
}

function derUtf8String(value: string): Buffer {
  return tlv(0x0c, Buffer.from(value, 'utf8'));
}

function derUtcTime(date: Date): Buffer {
  const y = String(date.getUTCFullYear() % 100).padStart(2, '0');
  const mo = String(date.getUTCMonth() + 1).padStart(2, '0');
  const d = String(date.getUTCDate()).padStart(2, '0');
  const h = String(date.getUTCHours()).padStart(2, '0');
  const mi = String(date.getUTCMinutes()).padStart(2, '0');
  const s = String(date.getUTCSeconds()).padStart(2, '0');
  return tlv(0x17, Buffer.from(`${y}${mo}${d}${h}${mi}${s}Z`, 'ascii'));
}

function derBoolean(value: boolean): Buffer {
  return tlv(0x01, Buffer.from([value ? 0xff : 0x00]));
}

function derBitString(content: Buffer): Buffer {
  return tlv(0x03, Buffer.from([0x00, ...content]));
}

function derContextExplicit(tag: number, content: Buffer): Buffer {
  return tlv(0xa0 | tag, content);
}

function derName(commonName: string, organization: string): Buffer {
  const cn = derSet(derSequence(derOid([2, 5, 4, 3]), derUtf8String(commonName)));
  const o = derSet(derSequence(derOid([2, 5, 4, 10]), derUtf8String(organization)));
  return derSequence(cn, o);
}

function rsaPublicKeyDer(publicKey: crypto.KeyObject): Buffer {
  return publicKey.export({ type: 'pkcs1', format: 'der' }) as Buffer;
}

function toPem(der: Buffer, label: string): string {
  const base64 = der.toString('base64').replace(/(.{64})/g, '$1\n');
  return `-----BEGIN ${label}-----\n${base64}\n-----END ${label}-----\n`;
}

export interface SelfSignedCertOptions {
  commonName: string;
  organization?: string;
  altNames?: string[];
  ipAddresses?: string[];
  notBefore: Date;
  notAfter: Date;
}

export function makeSelfSignedCert(options: SelfSignedCertOptions): CertPair {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

  const serial = crypto.randomBytes(16);
  if ((serial[0] ?? 0) & 0x80) {
    serial[0] = (serial[0] ?? 0) & 0x7f;
  }

  const algorithmId = derSequence(
    derOid([1, 2, 840, 113549, 1, 1, 11]),
    tlv(0x05, Buffer.alloc(0)),
  );
  const spki = derSequence(
    derSequence(derOid([1, 2, 840, 113549, 1, 1, 1]), tlv(0x05, Buffer.alloc(0))),
    derBitString(rsaPublicKeyDer(publicKey)),
  );

  const extensions: Buffer[] = [];
  extensions.push(derSequence(derOid([2, 5, 29, 19]), tlv(0x04, derSequence(derBoolean(true)))));
  const generalNames: Buffer[] = [];
  for (const dns of options.altNames ?? []) {
    generalNames.push(tlv(0x82, Buffer.from(dns, 'ascii')));
  }
  for (const ip of options.ipAddresses ?? []) {
    const parts = ip.split('.').map(Number);
    generalNames.push(tlv(0x87, Buffer.from(parts)));
  }
  if (generalNames.length > 0) {
    extensions.push(derSequence(derOid([2, 5, 29, 17]), tlv(0x04, derSequence(...generalNames))));
  }

  const organization = options.organization ?? 'Websec Test';
  const tbs = derSequence(
    derContextExplicit(0, derInteger(2n)),
    derInteger(BigInt(`0x${serial.toString('hex')}`)),
    algorithmId,
    derName(options.commonName, organization),
    derSequence(derUtcTime(options.notBefore), derUtcTime(options.notAfter)),
    derName(options.commonName, organization),
    spki,
    derContextExplicit(3, derSequence(...extensions)),
  );

  const signature = crypto.sign('sha256', tbs, privateKey);
  const certDer = derSequence(tbs, algorithmId, derBitString(Buffer.from(signature)));

  return {
    key: privateKey.export({ type: 'pkcs1', format: 'pem' }) as string,
    cert: toPem(certDer, 'CERTIFICATE'),
  };
}

export function selfSignedCertForLocalhost(validDays = 365): CertPair {
  const now = new Date();
  return makeSelfSignedCert({
    commonName: 'localhost',
    altNames: ['localhost'],
    ipAddresses: ['127.0.0.1'],
    notBefore: new Date(now.getTime() - 24 * 60 * 60 * 1000),
    notAfter: new Date(now.getTime() + validDays * 24 * 60 * 60 * 1000),
  });
}

export function expiredSelfSignedCert(): CertPair {
  const now = new Date();
  return makeSelfSignedCert({
    commonName: 'localhost',
    altNames: ['localhost'],
    ipAddresses: ['127.0.0.1'],
    notBefore: new Date(now.getTime() - 400 * 24 * 60 * 60 * 1000),
    notAfter: new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000),
  });
}

export function certForOtherHostname(hostname: string): CertPair {
  const now = new Date();
  return makeSelfSignedCert({
    commonName: hostname,
    altNames: [hostname],
    notBefore: new Date(now.getTime() - 24 * 60 * 60 * 1000),
    notAfter: new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000),
  });
}
