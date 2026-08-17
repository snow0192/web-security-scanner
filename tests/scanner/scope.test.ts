import { describe, expect, it } from 'vitest';

import { authorizeTarget, isAllowlisted } from '../../src/scanner/scope.js';
import type { WebsecConfig } from '../../src/types/scanner.js';

const CONFIG: WebsecConfig = { authorizedTargets: [] };

describe('authorizeTarget', () => {
  it('allows any target in passive mode', async () => {
    const decision = await authorizeTarget(
      new URL('https://example.com/'),
      'passive',
      CONFIG,
      false,
    );
    expect(decision.authorized).toBe(true);
    expect(decision.reason).toBe('passive');
  });

  it('allows localhost in safe mode', async () => {
    const decision = await authorizeTarget(
      new URL('http://localhost:3000/'),
      'safe',
      CONFIG,
      false,
    );
    expect(decision.authorized).toBe(true);
    expect(decision.reason).toBe('localhost');
  });

  it('allows loopback IPs in safe mode', async () => {
    const decision = await authorizeTarget(
      new URL('http://127.0.0.1:8080/'),
      'safe',
      CONFIG,
      false,
    );
    expect(decision.authorized).toBe(true);
  });

  it('allows private IPs in safe mode', async () => {
    const decision = await authorizeTarget(new URL('http://192.168.1.5/'), 'safe', CONFIG, false);
    expect(decision.authorized).toBe(true);
    expect(decision.reason).toBe('private-address');
  });

  it('denies public targets without authorization', async () => {
    const decision = await authorizeTarget(new URL('https://example.com/'), 'safe', CONFIG, false);
    expect(decision.authorized).toBe(false);
    expect(decision.reason).toBeNull();
  });

  it('allows allowlisted targets', async () => {
    const config: WebsecConfig = { authorizedTargets: ['example.test'] };
    const decision = await authorizeTarget(new URL('https://example.test/'), 'safe', config, false);
    expect(decision.authorized).toBe(true);
    expect(decision.reason).toBe('allowlist');
  });

  it('allows wildcard allowlist entries', async () => {
    const config: WebsecConfig = { authorizedTargets: ['*.example.test'] };
    const decision = await authorizeTarget(
      new URL('https://app.example.test/'),
      'safe',
      config,
      false,
    );
    expect(decision.authorized).toBe(true);
  });

  it('does not allow wildcard allowlist to match the bare domain', async () => {
    const config: WebsecConfig = { authorizedTargets: ['*.example.test'] };
    const decision = await authorizeTarget(new URL('https://example.test/'), 'safe', config, false);
    expect(decision.authorized).toBe(false);
  });

  it('allows URLs with scheme in the allowlist', async () => {
    const config: WebsecConfig = { authorizedTargets: ['https://example.test/'] };
    const decision = await authorizeTarget(new URL('https://example.test/'), 'safe', config, false);
    expect(decision.authorized).toBe(true);
  });

  it('allows the authorized flag for public targets', async () => {
    const decision = await authorizeTarget(new URL('https://example.com/'), 'safe', CONFIG, true);
    expect(decision.authorized).toBe(true);
    expect(decision.reason).toBe('authorized-flag');
  });

  it('allows localhost in lab mode', async () => {
    const decision = await authorizeTarget(new URL('http://localhost:3000/'), 'lab', CONFIG, false);
    expect(decision.authorized).toBe(true);
  });

  it('allows allowlisted targets in lab mode', async () => {
    const config: WebsecConfig = { authorizedTargets: ['example.test'] };
    const decision = await authorizeTarget(new URL('http://example.test/'), 'lab', config, false);
    expect(decision.authorized).toBe(true);
  });

  it('denies public targets in lab mode without authorization', async () => {
    const decision = await authorizeTarget(new URL('http://example.com/'), 'lab', CONFIG, false);
    expect(decision.authorized).toBe(false);
  });

  it('allows public targets in lab mode with the flag', async () => {
    const decision = await authorizeTarget(new URL('http://example.com/'), 'lab', CONFIG, true);
    expect(decision.authorized).toBe(true);
  });
});

describe('isAllowlisted', () => {
  it('matches exact hostnames case-insensitively', () => {
    expect(isAllowlisted('Example.TEST', ['example.test'])).toBe(true);
  });

  it('ignores empty entries', () => {
    expect(isAllowlisted('example.test', ['', '  '])).toBe(false);
  });

  it('strips ports from entries', () => {
    expect(isAllowlisted('example.test', ['example.test:8080'])).toBe(true);
  });

  it('does not match unrelated hosts', () => {
    expect(isAllowlisted('evil.com', ['example.test'])).toBe(false);
  });
});
