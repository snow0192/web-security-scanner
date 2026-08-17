import type { Finding } from '../types/scanner.js';
import { makeFinding } from '../rules/registry.js';
import { truncate } from './masking.js';

const STACK_TRACE_RE =
  /(?:^\s*at\s+[\w$<>./]+(?:\s+\([^)]*\))?\s+\(\s*\d+:\d+\s*\)|Error\s*:|Traceback\s*\(most recent call last\)|\s+at\s+[^\n]*:\d+:\d+)/im;

const INTERNAL_PATH_RE =
  /(?:\/home\/[a-z]+\/|C:\\[^"\s]+|\\app\\[^"\s]+|\/var\/www|\/srv\/|\.\.\/[^"\s]*src\/)/i;

const DB_DETAILS_RE =
  /(?:SQLSTATE|ORA-\d{4,5}|mysql(?:i|n|ndb)?[\s:=-]+(?:error|syntax)|PostgreSQL.{0,50}(?:error|violation)|SQLiteException|Duplicate entry|PG::\w+Error)/i;

const VERBOSE_RE =
  /(?:stack trace|stacktrace|unhandled exception|exception occurred|debug output)/i;

export interface ErrorBodyAnalysis {
  findings: Finding[];
}

export function analyzeErrorBody(body: string): ErrorBodyAnalysis {
  const findings: Finding[] = [];

  if (body.length === 0) return { findings };

  const stackMatch = body.match(STACK_TRACE_RE);
  if (stackMatch) {
    findings.push(
      makeFinding(
        'verbose-error-stack-trace',
        `Response body contains: ${truncate(stackMatch[0].trim(), 200)}`,
      ),
    );
  }

  const dbMatch = body.match(DB_DETAILS_RE);
  if (dbMatch) {
    findings.push(
      makeFinding(
        'verbose-error-db-details',
        `Response body contains: ${truncate(dbMatch[0].trim(), 200)}`,
      ),
    );
  }

  const pathMatch = body.match(INTERNAL_PATH_RE);
  if (pathMatch && !stackMatch) {
    findings.push(
      makeFinding(
        'verbose-error-internal-path',
        `Response body contains: ${truncate(pathMatch[0].trim(), 200)}`,
      ),
    );
  }

  if (findings.length === 0 && VERBOSE_RE.test(body) && body.length > 200) {
    findings.push(
      makeFinding(
        'verbose-error-details',
        `Response body is ${body.length} bytes and contains debug keywords`,
      ),
    );
  }

  return { findings };
}
