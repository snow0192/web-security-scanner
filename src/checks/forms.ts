import type { CheckItem, Finding } from '../types/scanner.js';
import { makeFinding } from '../rules/registry.js';
import { extractForms, hasCsrfToken } from '../utils/html.js';
import type { Check, CheckContext } from './context.js';

export const formsCheck: Check = async (ctx: CheckContext) => {
  const started = performance.now();
  const items: CheckItem[] = [];
  const findings: Finding[] = [];

  const forms = extractForms(ctx.initial.body);

  if (forms.length === 0) {
    items.push({ label: 'Forms', status: 'info', detail: 'No forms detected' });
    return {
      id: 'forms',
      title: 'FORMS',
      category: 'forms',
      items,
      findings,
      durationMs: performance.now() - started,
    };
  }

  items.push({ label: 'Forms found', status: 'info', detail: `${forms.length} form(s)` });

  const stateChangingForms = forms.filter((f) => f.method.toLowerCase() !== 'get');
  const withoutCsrf = stateChangingForms.filter((f) => !hasCsrfToken(f));
  if (withoutCsrf.length > 0) {
    items.push({
      label: 'CSRF protection',
      status: 'warning',
      detail: `${withoutCsrf.length} form(s) without token`,
    });
    findings.push(
      makeFinding('form-no-csrf', `${withoutCsrf.length} form(s) lack a CSRF token`, {
        severity: ctx.mode === 'safe' ? 'LOW' : undefined,
      }),
    );
  } else {
    items.push({
      label: 'CSRF protection',
      status: 'passed',
      detail: 'All state-changing forms include a token',
    });
  }

  const insecureActions = forms.filter((f) => f.action.startsWith('http:'));
  if (insecureActions.length > 0) {
    items.push({
      label: 'Form transport',
      status: 'failed',
      detail: `${insecureActions.length} form(s) use HTTP`,
    });
    findings.push(
      makeFinding(
        'form-insecure-action',
        `Form action(s): ${insecureActions.map((f) => f.action).join(', ')}`,
      ),
    );
  } else if (ctx.initial.url.startsWith('https://') && forms.some((f) => f.action === '')) {
    items.push({
      label: 'Form transport',
      status: 'warning',
      detail: 'Form(s) submit to the current page',
    });
    findings.push(
      makeFinding('form-insecure-action', 'Form without explicit HTTPS action', {
        severity: 'LOW',
      }),
    );
  } else {
    items.push({ label: 'Form transport', status: 'passed' });
  }

  return {
    id: 'forms',
    title: 'FORMS',
    category: 'forms',
    items,
    findings,
    durationMs: performance.now() - started,
  };
};
