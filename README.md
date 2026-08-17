# websec

A passive and safe web security scanner for authorized testing targets. `websec` audits HTTP response attributes — headers, TLS, forms, server technology, and more — without brute force, credential stuffing, crawling, wordlists, or destructive requests.

> **Authorization matters.** The scanner refuses to run active checks against targets it cannot verify as authorized. Only scan systems you own or have explicit written authorization to test.

## Features

- **Three scan modes**, each with a progressively deeper request budget:
  - `passive` — inspects only the initial response (no extra probes).
  - `safe` — adds read-only probes: HTTP→HTTPS redirect checks, header probing, error-verbosity checks.
  - `lab` — adds deliberately intrusive probes (TRACE/PUT method detection, debug endpoint probing) intended only for local lab targets.
- **Scoring and risk** — a 0–100 security score derived from finding severities, with a WEAK / FAIR / GOOD / EXCELLENT risk band.
- **10 checks** covering security headers, TLS certificate and hostname validation, redirect handling, CORS, CSP, CSRF, clickjacking, open redirects, method exposure, and information disclosure.
- **Strict authorization model** — public targets require `--authorized` (safe/lab) or an allowlist entry in the config file; local hosts are always allowed.
- **Safety guarantees** — no POST/PATCH/DELETE requests are ever sent; request throttling (60 req/min), 5-redirect cap, body truncation at 256 KB, credential-bearing URLs refused, cookies and sensitive headers redacted from reports.
- **JSON and SARIF output** for tooling; config file support via `websec.config.json`.
- **A deliberately vulnerable example site** (`npm run lab`) for experimentation.

## Requirements

- Node.js >= 20

## Install

```bash
npm install
npm run build
npm link   # optional: exposes the `websec` command
```

## Usage

```bash
# Scan a local target with safe checks (default mode)
websec scan http://localhost:3000/

# Read-only passive scan of any target
websec scan https://example.com --mode passive

# Active lab checks against a local lab target
websec scan http://127.0.0.1:3100/ --mode lab

# Machine-readable output
websec scan http://localhost:3000/ --json
websec scan http://localhost:3000/ --sarif

# Declare an authorized public target for active scanning
websec scan https://staging.example.com --mode safe --authorized
```

### CLI reference

```
Usage: websec [options] [command]

Options:
  -V, --version             output the version number
  -h, --help                display help for command

Commands:
  scan <url>                Scan a web target (only systems you own or have
                            explicit authorization to test)
  rules                     List all security rules and severities
  version                   Print the websec version
```

`websec scan` options:

| Option                     | Description                                                    |
| -------------------------- | -------------------------------------------------------------- |
| `--mode <mode>`            | `passive`, `safe` (default), or `lab`                          |
| `--json`                   | output results as JSON                                         |
| `--sarif`                  | output results as SARIF 2.1.0                                  |
| `--verbose`                | print detailed evidence and request statistics                 |
| `--quiet`                  | print only the score summary                                   |
| `--no-color`               | disable colored output                                         |
| `--timeout <ms>`           | per-request timeout (default 10000)                            |
| `--max-redirects <number>` | maximum redirects per request (default 5)                      |
| `--user-agent <string>`    | user agent to send                                             |
| `--config <path>`          | path to a `websec.config.json` file                            |
| `--authorized`             | explicitly declare the target is authorized for active testing |

### Exit codes

- `0` — scan completed with no findings at or above LOW severity
- `1` — scan completed and relevant findings were detected
- `2` — usage, configuration, authorization, or connection errors

## Configuration

`websec.config.json` in the project root (or `--config <path>`):

```json
{
  "authorizedTargets": ["https://staging.example.com"],
  "userAgent": "my-team-scanner/2.0",
  "maxRequests": 60,
  "minRequestIntervalMs": 40,
  "timeout": 10000,
  "maxRedirects": 5
}
```

`authorizedTargets` entries allow active (safe/lab) scanning of the listed hosts. Local hosts (localhost, 127.0.0.1, ::1) are always authorized for active scanning.

## Checks

| Check                  | Findings                                                                                                                                                              |
| ---------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| HTTP                   | HTTPS-not-enabled, missing HTTP→HTTPS redirect, insecure redirect (downgrade), redirect loop, chain exhaustion, cross-host redirect                                   |
| TLS                    | Certificate errors, self-signed certificate, hostname mismatch, invalid or expired certificates                                                                       |
| Security headers       | Missing `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control` |
| CSP                    | `unsafe-inline`/`unsafe-eval` in script directives, wildcard sources, missing upgrade-insecure-requests                                                               |
| CORS                   | Reflected origin with credentials, `Access-Control-Allow-Origin: *` with credentials, wildcard methods                                                                |
| Forms                  | Forms without CSRF tokens, HTTP form actions                                                                                                                          |
| Methods                | TRACE enabled, PUT enabled (lab mode)                                                                                                                                 |
| Open redirect          | Redirect to a different host or to `javascript:`/`data:` schemes                                                                                                      |
| Clickjacking           | No framing protection                                                                                                                                                 |
| Information disclosure | Versioned `Server` header, `X-Powered-By`, internal header disclosure, verbose error bodies, exposed debug endpoints                                                  |

## Development

```bash
npm run typecheck    # tsc --noEmit
npm run lint         # eslint
npm run format:check # prettier --check
npm test             # vitest run (365 tests)
npm run lab          # start the vulnerable example site on http://localhost:3000
```

The test suite spins up real local HTTP/HTTPS servers (including a pure-JS X.509 certificate generator for TLS tests) and exercises the CLI end to end, including the authorization model and exit codes.

## Safety model

`websec` is designed to be safe to run against authorized targets:

- **No destructive requests** — POST, PATCH, DELETE, CONNECT, PROPFIND, MKCOL, and MERGE are never sent.
- **Method policy** — TRACE and PUT probes run only in `lab` mode, and only against local targets unless explicitly authorized.
- **Rate limiting** — the client is throttled to 60 requests per minute, with a 40 ms minimum interval between requests.
- **Request caps** — redirects are capped at 5 per request; response bodies are truncated at 256 KB.
- **Credential hygiene** — URLs containing usernames or passwords are refused; `Cookie`/`Authorization`-style headers are stripped from requests; cookies and secrets are masked in reports.
- **No crawling** — only the target URL and explicitly constructed probe paths are requested.

## License

MIT
