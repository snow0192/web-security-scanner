import { describe, expect, it } from 'vitest';

import { runCli } from '../helpers/cli.js';
import { startRoutesServer } from '../helpers/server.js';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

describe('websec version', () => {
  it('prints the version', async () => {
    const result = await runCli(['version']);
    expect(result.code).toBe(0);
    expect(result.stdout.trim()).toMatch(/^\d+\.\d+\.\d+$/);
  });

  it('supports the -V flag', async () => {
    const result = await runCli(['-V']);
    expect(result.stdout).toMatch(/^\d+\.\d+\.\d+/);
  });
});

describe('websec rules', () => {
  it('lists rules', async () => {
    const result = await runCli(['rules']);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain('missing-csp');
    expect(result.stdout).toContain('WEBSEC RULES');
  });

  it('lists rules as JSON', async () => {
    const result = await runCli(['rules', '--json']);
    const parsed = JSON.parse(result.stdout) as Array<{ id: string }>;
    expect(parsed.length).toBeGreaterThan(45);
    expect(parsed[0]?.id).toBeTruthy();
  });
});

describe('websec help', () => {
  it('prints help for the scan command', async () => {
    const result = await runCli(['scan', '--help']);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain('--mode');
    expect(result.stdout).toContain('--json');
    expect(result.stdout).toContain('--sarif');
  });

  it('prints the program help', async () => {
    const result = await runCli(['--help']);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain('scan');
    expect(result.stdout).toContain('rules');
  });
});

describe('websec scan authorization', () => {
  it('denies public targets with exit code 2', async () => {
    const result = await runCli(['scan', 'https://example.com']);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain('not authorized');
  });

  it('denies public targets in lab mode with exit code 2', async () => {
    const result = await runCli(['scan', 'http://example.com', '--mode', 'lab']);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain('LAB MODE');
  });

  it('denies with the documented error box', async () => {
    const result = await runCli(['scan', 'https://example.com']);
    expect(result.stderr).toContain('ERROR');
    expect(result.stderr).toContain('Exit code: 2');
  });

  it('allows passive mode for any target', async () => {
    // The target never resolves, so the scan fails with a connection error,
    // but authorization itself must pass.
    const result = await runCli([
      'scan',
      'http://websec-fixture.test:1/',
      '--mode',
      'passive',
      '--timeout',
      '500',
    ]);
    expect(result.stderr).not.toContain('not authorized');
  });
});

describe('websec scan execution', () => {
  it('exits 0 for clean targets', async () => {
    const server = await startRoutesServer({
      '/': {
        headers: {
          'Content-Security-Policy': "default-src 'self'",
          'X-Content-Type-Options': 'nosniff',
          'X-Frame-Options': 'DENY',
          'Referrer-Policy': 'strict-origin-when-cross-origin',
          'Permissions-Policy': 'camera=()',
          'Cache-Control': 'no-store',
        },
        body: '<html></html>',
      },
      '*': { status: 404, body: 'nope' },
    });
    const result = await runCli(['scan', server.url, '--mode', 'passive']);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain('WEB SECURITY SCANNER');
    await server.close();
  });

  it('exits 1 when relevant findings exist', async () => {
    const server = await startRoutesServer({
      '/': { headers: { 'X-Powered-By': 'Express/4.18.2' }, body: '<form action="/x"></form>' },
    });
    const result = await runCli(['scan', server.url, '--mode', 'passive', '--verbose']);
    expect(result.code).toBe(1);
    expect(result.stdout).toContain('framework-disclosure');
    await server.close();
  });

  it('prints JSON output', async () => {
    const server = await startRoutesServer({
      '/': { headers: { 'X-Powered-By': 'Express/4.18.2' }, body: 'x' },
    });
    const result = await runCli(['scan', server.url, '--mode', 'passive', '--json']);
    const parsed = JSON.parse(result.stdout) as { target: string; findings: unknown[] };
    expect(new URL(parsed.target).href).toBe(new URL(server.url).href);
    expect(parsed.findings.length).toBeGreaterThan(0);
    await server.close();
  });

  it('prints SARIF output', async () => {
    const server = await startRoutesServer({ '/': { body: 'x' } });
    const result = await runCli(['scan', server.url, '--mode', 'passive', '--sarif']);
    const parsed = JSON.parse(result.stdout) as { version: string };
    expect(parsed.version).toBe('2.1.0');
    await server.close();
  });

  it('supports quiet mode', async () => {
    const server = await startRoutesServer({ '/': { body: 'x' } });
    const result = await runCli(['scan', server.url, '--mode', 'passive', '--quiet']);
    expect(result.stdout).toContain('Score:');
    expect(result.stdout).not.toContain('WEB SECURITY SCANNER');
    await server.close();
  });

  it('supports --no-color', async () => {
    const server = await startRoutesServer({ '/': { body: 'x' } });
    const result = await runCli(['scan', server.url, '--mode', 'passive', '--no-color']);
    expect(result.stdout).not.toContain('\x1b[');
    await server.close();
  });

  it('supports verbose mode', async () => {
    const server = await startRoutesServer({ '/': { body: 'x' } });
    const result = await runCli(['scan', server.url, '--mode', 'passive', '--verbose']);
    expect(result.stdout).toContain('Requests:');
    await server.close();
  });

  it('loads configuration from --config', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'websec-cli-'));
    const configPath = join(dir, 'websec.config.json');
    writeFileSync(configPath, JSON.stringify({ authorizedTargets: ['websec-fixture.test'] }));
    const result = await runCli([
      'scan',
      'http://websec-fixture.test:1/',
      '--config',
      configPath,
      '--timeout',
      '500',
    ]);
    expect(result.stderr).not.toContain('not authorized');
  });

  it('fails with exit 2 when the config file is missing', async () => {
    const result = await runCli([
      'scan',
      'http://localhost:1/',
      '--config',
      'C:\\definitely\\missing\\config.json',
      '--timeout',
      '300',
    ]);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain('Config file not found');
  });
});

describe('websec scan argument errors', () => {
  it('rejects invalid modes with exit 2', async () => {
    const result = await runCli([
      'scan',
      'http://localhost:1/',
      '--mode',
      'crazy',
      '--timeout',
      '300',
    ]);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain('Invalid mode');
  });

  it('rejects invalid URLs with exit 2', async () => {
    const result = await runCli(['scan', 'not-a-url', '--mode', 'passive']);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain('Invalid URL');
  });

  it('rejects unsupported schemes with exit 2', async () => {
    const result = await runCli(['scan', 'ftp://example.com', '--mode', 'passive']);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain('Unsupported protocol');
  });

  it('rejects missing arguments with exit 2', async () => {
    const result = await runCli(['scan']);
    expect(result.code).toBe(2);
  });

  it('rejects unknown options with exit 2', async () => {
    const result = await runCli(['scan', 'http://localhost:1/', '--nope']);
    expect(result.code).toBe(2);
  });

  it('rejects invalid timeout values with exit 2', async () => {
    const result = await runCli([
      'scan',
      'http://localhost:1/',
      '--timeout',
      'abc',
      '--mode',
      'passive',
    ]);
    expect(result.code).toBe(2);
  });
});

describe('websec scan lab mode', () => {
  it('prints the lab banner to stderr', async () => {
    const server = await startRoutesServer({ '/': { body: 'x' } });
    const result = await runCli(['scan', server.url, '--mode', 'lab', '--json']);
    expect(result.stderr).toContain('LAB MODE');
    // JSON output must remain valid even with the banner on stderr.
    expect(() => JSON.parse(result.stdout)).not.toThrow();
    await server.close();
  });
});
