import { describe, expect, it } from 'vitest';
import { canonicalizeJson, computePolicyRulesSha256 } from '../lib/policyHash.js';

describe('Policy canonical JSON & SHA-256 hashing', () => {
  it('produces identical canonical output regardless of key order', () => {
    const a = { z: 1, a: { d: true, b: [1, 2, 3] } };
    const b = { a: { b: [1, 2, 3], d: true }, z: 1 };

    expect(canonicalizeJson(a)).toBe('{"a":{"b":[1,2,3],"d":true},"z":1}');
    expect(canonicalizeJson(a)).toBe(canonicalizeJson(b));
    expect(computePolicyRulesSha256(a)).toBe(computePolicyRulesSha256(b));
  });

  it('produces a 64-character lowercase hex SHA-256 digest', () => {
    const digest = computePolicyRulesSha256({ policyVersion: 'policy_v1', enabled: true });
    expect(digest).toMatch(/^[0-9a-f]{64}$/);
  });
});
