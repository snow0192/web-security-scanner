import { isIP } from 'node:net';

import type { ScanMode, WebsecConfig } from '../types/scanner.js';
import { isLocalAddress, isLocalhostHostname, isPrivateIp } from '../utils/url.js';

export type ScopeReason =
  'passive' | 'localhost' | 'private-address' | 'allowlist' | 'authorized-flag';

export interface ScopeDecision {
  authorized: boolean;
  reason: ScopeReason | null;
}

export function isAllowlisted(hostname: string, entries: string[]): boolean {
  const h = hostname.toLowerCase();
  for (const raw of entries) {
    let entry = raw.trim();
    if (entry === '') continue;
    if (entry.startsWith('http://') || entry.startsWith('https://')) {
      try {
        entry = new URL(entry).hostname;
      } catch {
        continue;
      }
    }
    entry = entry
      .toLowerCase()
      .replace(/^\[|\]$/g, '')
      .replace(/:\d+$/, '');
    if (entry === h) return true;
    if (entry.startsWith('*.') && h.endsWith(entry.slice(1)) && h.length > entry.length - 1) {
      return true;
    }
  }
  return false;
}

export async function authorizeTarget(
  target: URL,
  mode: ScanMode,
  config: WebsecConfig,
  authorizedFlag: boolean,
): Promise<ScopeDecision> {
  if (mode === 'passive') {
    return { authorized: true, reason: 'passive' };
  }

  if (isLocalhostHostname(target.hostname)) {
    return { authorized: true, reason: 'localhost' };
  }

  if (isIP(target.hostname.replace(/^\[|\]$/g, '')) !== 0 && isPrivateIp(target.hostname)) {
    return { authorized: true, reason: 'private-address' };
  }

  if (await isLocalAddress(target.hostname)) {
    return { authorized: true, reason: 'private-address' };
  }

  if (isAllowlisted(target.hostname, config.authorizedTargets)) {
    return { authorized: true, reason: 'allowlist' };
  }

  if (authorizedFlag) {
    return { authorized: true, reason: 'authorized-flag' };
  }

  return { authorized: false, reason: null };
}
