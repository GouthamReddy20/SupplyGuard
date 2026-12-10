import { createHash } from 'node:crypto';

export type JsonValue =
  string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue };

export function canonicalizeJson(value: JsonValue): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(',')}]`;
  }
  const sortedKeys = Object.keys(value).sort();
  const entries = sortedKeys.map(
    (key) => `${JSON.stringify(key)}:${canonicalizeJson(value[key] as JsonValue)}`,
  );
  return `{${entries.join(',')}}`;
}

export function computePolicyRulesSha256(rulesConfig: JsonValue): string {
  return createHash('sha256').update(canonicalizeJson(rulesConfig), 'utf8').digest('hex');
}
