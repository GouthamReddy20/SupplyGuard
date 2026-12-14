const PURL_TYPE_RE = /^[a-zA-Z][a-zA-Z0-9.+-]*$/;
const BAD_PERCENT_RE = /%(?![0-9a-fA-F]{2})/;

const CASE_INSENSITIVE_PURL_TYPES = new Set(['npm', 'nuget', 'composer', 'pypi']);
const KNOWN_CASE_SENSITIVE_PURL_TYPES = new Set([
  'golang',
  'maven',
  'cargo',
  'oci',
  'docker',
  'deb',
  'rpm',
  'apk',
  'generic',
]);

export type PurlParseResult =
  | { readonly valid: true; readonly type: string; readonly canonical: string | null }
  | { readonly valid: false; readonly reason: string };

export type CpeParseResult =
  | { readonly valid: true; readonly canonical: string }
  | { readonly valid: false; readonly reason: string };

export function parseAndNormalizePurl(raw: string): PurlParseResult {
  const trimmed = raw.trim();
  if (!trimmed.toLowerCase().startsWith('pkg:')) {
    return { valid: false, reason: 'PURL must start with "pkg:".' };
  }

  let rest = trimmed.slice(4);
  if (BAD_PERCENT_RE.test(rest)) {
    return { valid: false, reason: 'PURL contains invalid percent-encoding.' };
  }

  let subpath = '';
  const hashIdx = rest.indexOf('#');
  if (hashIdx >= 0) {
    subpath = rest.slice(hashIdx + 1).replace(/^\/+|\/+$/g, '');
    rest = rest.slice(0, hashIdx);
  }

  let qualifiersStr = '';
  const qIdx = rest.indexOf('?');
  if (qIdx >= 0) {
    qualifiersStr = rest.slice(qIdx + 1);
    rest = rest.slice(0, qIdx);
  }

  rest = rest.replace(/^\/+/, '');
  const slashIdx = rest.indexOf('/');
  if (slashIdx <= 0) {
    return { valid: false, reason: 'PURL is missing package type or name.' };
  }

  const rawType = rest.slice(0, slashIdx);
  if (!PURL_TYPE_RE.test(rawType)) {
    return { valid: false, reason: `Invalid PURL type "${rawType}".` };
  }
  const type = rawType.toLowerCase();
  const afterType = rest.slice(slashIdx + 1);

  let version = '';
  let namePart = afterType;
  const lastAt = afterType.lastIndexOf('@');
  if (lastAt >= 0) {
    version = afterType.slice(lastAt + 1);
    namePart = afterType.slice(0, lastAt);
  }

  const segments = namePart.split('/').filter((s) => s.length > 0);
  if (segments.length === 0) {
    return { valid: false, reason: 'PURL is missing package name.' };
  }

  let name = segments[segments.length - 1]!;
  let namespace = segments.slice(0, -1).join('/');

  if (type === 'pypi') {
    name = name.toLowerCase().replace(/[-_.]+/g, '-');
    if (namespace) namespace = namespace.toLowerCase();
  } else if (CASE_INSENSITIVE_PURL_TYPES.has(type)) {
    name = name.toLowerCase();
    if (namespace) namespace = namespace.toLowerCase();
  }

  const normalizedQualifiers = qualifiersStr
    ? qualifiersStr
        .split('&')
        .filter((q) => q.length > 0)
        .map((q) => {
          const eq = q.indexOf('=');
          if (eq <= 0) return q.toLowerCase();
          return `${q.slice(0, eq).toLowerCase()}=${q.slice(eq + 1)}`;
        })
        .sort()
        .join('&')
    : '';

  const isSupported =
    CASE_INSENSITIVE_PURL_TYPES.has(type) || KNOWN_CASE_SENSITIVE_PURL_TYPES.has(type);

  if (!isSupported) {
    return { valid: true, type, canonical: null };
  }

  const pathPart = namespace ? `${namespace}/${name}` : name;
  const verPart = version ? `@${version}` : '';
  const qualPart = normalizedQualifiers ? `?${normalizedQualifiers}` : '';
  const subPart = subpath ? `#${subpath}` : '';

  return {
    valid: true,
    type,
    canonical: `pkg:${type}/${pathPart}${verPart}${qualPart}${subPart}`,
  };
}

function splitUnescapedColons(input: string): string[] {
  const fields: string[] = [];
  let current = '';
  let escaped = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    if (escaped) {
      current += '\\' + ch;
      escaped = false;
    } else if (ch === '\\') {
      escaped = true;
    } else if (ch === ':') {
      fields.push(current);
      current = '';
    } else {
      current += ch;
    }
  }
  if (escaped) current += '\\';
  fields.push(current);
  return fields;
}

export function parseAndNormalizeCpe(raw: string): CpeParseResult {
  const trimmed = raw.trim();
  if (trimmed.startsWith('cpe:2.3:')) {
    const fields = splitUnescapedColons(trimmed);
    if (fields.length !== 13) {
      return {
        valid: false,
        reason: `CPE 2.3 formatted string must have 13 colon-separated fields (found ${fields.length}).`,
      };
    }
    const part = fields[2];
    if (part !== 'a' && part !== 'h' && part !== 'o') {
      return { valid: false, reason: `Invalid CPE 2.3 part "${part ?? ''}".` };
    }
    const normalized = fields.map((f, idx) => (idx <= 5 ? f.toLowerCase() : f)).join(':');
    return { valid: true, canonical: normalized };
  }

  if (/^cpe:\/[aho](:|$)/i.test(trimmed)) {
    return { valid: true, canonical: trimmed.toLowerCase() };
  }

  return { valid: false, reason: 'Unrecognized CPE 2.2 URI or CPE 2.3 formatted string.' };
}
