import tls from 'node:tls';

import { TimeoutError } from './errors.js';

export interface TlsInspection {
  host: string;
  port: number;
  protocol: string | null;
  cipher: string | null;
  cert: tls.PeerCertificate | null;
  certificateError: string | null;
  trusted: boolean;
  expired: boolean;
  expiringSoon: boolean;
  hostnameMatch: boolean;
  selfSigned: boolean;
}

function connectForInspection(
  host: string,
  port: number,
  servername: string,
  timeoutMs: number,
): Promise<tls.TLSSocket> {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host,
      port,
      servername,
      rejectUnauthorized: false,
      timeout: timeoutMs,
    });
    const onTimeout = () => {
      socket.destroy();
      reject(new TimeoutError(`TLS handshake timed out after ${timeoutMs}ms: ${host}:${port}`));
    };
    socket.once('timeout', onTimeout);
    socket.once('error', (err) => {
      socket.removeListener('timeout', onTimeout);
      reject(err);
    });
    socket.once('secureConnect', () => {
      socket.removeListener('timeout', onTimeout);
      resolve(socket);
    });
  });
}

function checkTrusted(
  host: string,
  port: number,
  servername: string,
  timeoutMs: number,
): Promise<{ trusted: boolean; error: string | null }> {
  return new Promise((resolve) => {
    const socket = tls.connect({
      host,
      port,
      servername,
      rejectUnauthorized: true,
      timeout: timeoutMs,
    });
    let settled = false;
    const timer = setTimeout(() => finish(false, 'TLS trust check timed out'), timeoutMs);
    const finish = (trusted: boolean, error: string | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      resolve({ trusted, error });
    };
    socket.once('secureConnect', () => finish(true, null));
    socket.once('error', (err) => finish(false, err.message));
  });
}

export async function inspectTls(
  host: string,
  port: number,
  timeoutMs: number,
): Promise<TlsInspection> {
  const servername = host;
  const base: TlsInspection = {
    host,
    port,
    protocol: null,
    cipher: null,
    cert: null,
    certificateError: null,
    trusted: false,
    expired: false,
    expiringSoon: false,
    hostnameMatch: false,
    selfSigned: false,
  };

  let socket: tls.TLSSocket;
  try {
    socket = await connectForInspection(host, port, servername, timeoutMs);
  } catch {
    return base;
  }

  base.protocol = socket.getProtocol();
  base.cipher = socket.getCipher()?.name ?? null;
  const cert = socket.getPeerCertificate();
  socket.destroy();

  if (cert === undefined || cert === null || Object.keys(cert).length === 0) {
    return base;
  }
  base.cert = cert;

  const validTo = new Date(cert.valid_to);
  const now = new Date();
  base.expired = Number.isNaN(validTo.getTime()) ? false : validTo.getTime() < now.getTime();
  base.expiringSoon =
    !base.expired &&
    !Number.isNaN(validTo.getTime()) &&
    validTo.getTime() - now.getTime() < 30 * 24 * 60 * 60 * 1000;
  base.selfSigned = cert.subject.CN === cert.issuer.CN || cert.subject.O === cert.issuer.O;

  // checkServerIdentity returns an Error on mismatch instead of throwing.
  const identityError = tls.checkServerIdentity(host, cert);
  base.hostnameMatch = identityError === undefined || identityError === null;

  const trust = await checkTrusted(host, port, servername, timeoutMs);
  base.trusted = trust.trusted;
  base.certificateError = trust.error;

  return base;
}
