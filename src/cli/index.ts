#!/usr/bin/env node

import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { Command } from 'commander';
import { CommanderError } from 'commander';

import { hasRelevantFindings, scan, validateConfig } from '../scanner/scanner.js';
import {
  renderErrorBox,
  renderLabBanner,
  renderRules,
  renderScanReport,
} from '../reporters/terminal.js';
import { renderJson } from '../reporters/json.js';
import { renderSarif } from '../reporters/sarif.js';
import { ruleList } from '../rules/registry.js';
import { VERSION } from '../version.js';
import type { ScanMode, WebsecConfig } from '../types/scanner.js';
import { ConfigError, WebsecError, isWebsecError } from '../utils/errors.js';

const MODES: ScanMode[] = ['passive', 'safe', 'lab'];

function validateMode(value: string): ScanMode {
  if (!MODES.includes(value as ScanMode)) {
    throw new ConfigError(`Invalid mode "${value}". Valid modes: ${MODES.join(', ')}.`);
  }
  return value as ScanMode;
}

function parsePositiveInt(value: string, name: string): number {
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed) || parsed < 0) {
    throw new ConfigError(`${name} must be a non-negative integer.`);
  }
  return parsed;
}

function loadConfig(configPath?: string): WebsecConfig | undefined {
  const file = configPath ? resolve(configPath) : resolve(process.cwd(), 'websec.config.json');
  if (!existsSync(file)) {
    if (configPath) {
      throw new ConfigError(`Config file not found: ${configPath}`);
    }
    return undefined;
  }
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(file, 'utf8'));
  } catch (err) {
    throw new ConfigError(
      `Failed to parse config file ${file}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  return validateConfig(raw);
}

function writeError(err: unknown): void {
  if (err instanceof CommanderError) {
    if (err.code === 'commander.helpDisplayed' || err.code === 'commander.version') {
      return;
    }
    process.stderr.write(`websec: ${err.message}\n`);
    return;
  }
  if (isWebsecError(err)) {
    process.stderr.write(`${renderErrorBox(err.message)}\n\nExit code: ${err.exitCode}\n`);
    return;
  }
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`${renderErrorBox(message)}\n\nExit code: 2\n`);
}

function buildProgram(): Command {
  const program = new Command();
  program.exitOverride();
  program
    .name('websec')
    .description('Passive and safe web security scanner for authorized testing targets')
    .version(VERSION, '-V, --version', 'output the version number');

  program
    .command('scan <url>')
    .description('Scan a web target (only systems you own or have explicit authorization to test)')
    .option('--mode <mode>', 'scan mode: passive, safe, lab', 'safe')
    .option('--json', 'output results as JSON')
    .option('--sarif', 'output results as SARIF 2.1.0')
    .option('--verbose', 'print detailed evidence and request statistics')
    .option('--quiet', 'print only the score summary')
    .option('--no-color', 'disable colored output')
    .option('--timeout <ms>', 'per-request timeout in milliseconds', '10000')
    .option('--max-redirects <number>', 'maximum redirects per request', '5')
    .option('--user-agent <string>', 'user agent to send')
    .option('--config <path>', 'path to a websec.config.json file')
    .option('--authorized', 'explicitly declare that the target is authorized for active testing')
    .action(async (url: string, options: Record<string, unknown>) => {
      const mode = validateMode(String(options.mode));
      const color =
        options.color !== false && process.stdout.isTTY === true && !process.env.NO_COLOR;
      const verbose = options.verbose === true;
      const quiet = options.quiet === true;

      if (mode === 'lab') {
        process.stderr.write(`${renderLabBanner()}\n\n`);
      }

      try {
        const config = loadConfig(
          options.config === undefined ? undefined : String(options.config),
        );
        const result = await scan(url, {
          mode,
          timeout: parsePositiveInt(String(options.timeout), 'timeout'),
          maxRedirects: parsePositiveInt(String(options.maxRedirects), 'max-redirects'),
          userAgent: options.userAgent === undefined ? undefined : String(options.userAgent),
          config,
          authorized: options.authorized === true,
          verbose,
        });

        if (options.sarif === true) {
          process.stdout.write(`${renderSarif(result)}\n`);
        } else if (options.json === true) {
          process.stdout.write(`${renderJson(result)}\n`);
        } else {
          process.stdout.write(`${renderScanReport(result, { color, verbose, quiet })}\n`);
        }

        process.exitCode = hasRelevantFindings(result) ? 1 : 0;
      } catch (err) {
        writeError(err);
        if (err instanceof WebsecError) {
          process.exitCode = err.exitCode;
        } else {
          process.exitCode = 2;
        }
      }
    });

  program
    .command('rules')
    .description('List all security rules used by the scanner')
    .option('--json', 'output rules as JSON')
    .action((options: Record<string, unknown>) => {
      const rules = ruleList();
      if (options.json === true) {
        process.stdout.write(`${JSON.stringify(rules, null, 2)}\n`);
      } else {
        process.stdout.write(
          `${renderRules(rules, { color: process.stdout.isTTY === true, verbose: false, quiet: false })}\n`,
        );
      }
    });

  program
    .command('version')
    .description('Print the websec version')
    .action(() => {
      process.stdout.write(`${VERSION}\n`);
    });

  return program;
}

export async function main(argv: string[]): Promise<number> {
  const program = buildProgram();
  try {
    await program.parseAsync(argv, { from: 'user' });
    return typeof process.exitCode === 'number' ? process.exitCode : 0;
  } catch (err) {
    writeError(err);
    if (err instanceof CommanderError) {
      const codes = new Set(['commander.helpDisplayed', 'commander.version', 'commander.help']);
      return codes.has(err.code) ? 0 : 2;
    }
    return err instanceof WebsecError ? err.exitCode : 2;
  }
}

// Node resolves symlinks for the module URL but not for process.argv[1], so a
// globally linked install (npm link) must be compared by real path.
const isMain =
  process.argv[1] !== undefined && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const code = await main(process.argv.slice(2));
  process.exit(code);
}
