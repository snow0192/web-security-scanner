export class WebsecError extends Error {
  readonly code: string;
  readonly exitCode: number;

  constructor(message: string, code: string, exitCode: number) {
    super(message);
    this.name = 'WebsecError';
    this.code = code;
    this.exitCode = exitCode;
  }
}

export class UrlError extends WebsecError {
  constructor(message: string) {
    super(message, 'URL_INVALID', 2);
    this.name = 'UrlError';
  }
}

export class UnauthorizedTargetError extends WebsecError {
  constructor() {
    super(
      'Target is not authorized for active scanning.\n\n' +
        'Use passive mode or explicitly configure the target\n' +
        'as an authorized testing target.',
      'TARGET_NOT_AUTHORIZED',
      2,
    );
    this.name = 'UnauthorizedTargetError';
  }
}

export class TimeoutError extends WebsecError {
  constructor(message: string) {
    super(message, 'TIMEOUT', 2);
    this.name = 'TimeoutError';
  }
}

export class RequestBudgetExceededError extends WebsecError {
  constructor() {
    super(
      'Request budget exceeded: the scan attempted more requests than allowed.',
      'REQUEST_BUDGET_EXCEEDED',
      2,
    );
    this.name = 'RequestBudgetExceededError';
  }
}

export class ConfigError extends WebsecError {
  constructor(message: string) {
    super(message, 'CONFIG_ERROR', 2);
    this.name = 'ConfigError';
  }
}

export class ScanError extends WebsecError {
  constructor(message: string) {
    super(message, 'SCAN_ERROR', 2);
    this.name = 'ScanError';
  }
}

export function isWebsecError(err: unknown): err is WebsecError {
  return err instanceof WebsecError;
}
