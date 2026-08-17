export interface FormInput {
  name: string;
  type: string;
  value: string;
}

export interface FormInfo {
  action: string;
  method: string;
  inputs: FormInput[];
}

const TAG_ATTR_RE = /(\w[\w-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/g;

function attributesOf(tag: string): Record<string, string> {
  const attrs: Record<string, string> = {};
  for (const match of tag.matchAll(TAG_ATTR_RE)) {
    const name = match[1];
    if (!name) continue;
    const value = (match[2] ?? match[3] ?? match[4] ?? '').trim();
    attrs[name.toLowerCase()] = value;
  }
  return attrs;
}

export function extractForms(html: string): FormInfo[] {
  const forms: FormInfo[] = [];
  let current: FormInfo | null = null;

  const re = /<form\b[^>]*>|<input\b[^>]*>/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(html)) !== null) {
    if (/^<form\b/i.test(match[0])) {
      const attrs = attributesOf(match[0]);
      current = {
        action: attrs.action ?? '',
        method: (attrs.method ?? 'get').toLowerCase(),
        inputs: [],
      };
      forms.push(current);
    } else if (current !== null) {
      const attrs = attributesOf(match[0]);
      current.inputs.push({
        name: attrs.name ?? '',
        type: attrs.type ?? 'text',
        value: attrs.value ?? '',
      });
    }
  }

  return forms;
}

const CSRF_NAME_RE =
  /(?:csrf|_token|authenticity_token|__requestverificationtoken|csrfmiddlewaretoken)/i;

export function hasCsrfToken(form: FormInfo): boolean {
  return form.inputs.some((input) => CSRF_NAME_RE.test(input.name));
}

export function hasPasswordField(html: string): boolean {
  return /<input\b[^>]*\btype\s*=\s*["']?password["']?[^>]*>/i.test(html);
}
