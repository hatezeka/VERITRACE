import { describe, expect, it } from 'vitest';
import { arr, decode, DecodeError, int, isoTime, obj, opt, sha256hex, str, uuid } from './decode';

describe('decode primitives', () => {
  it('accepts and normalizes valid values', () => {
    expect(decode(uuid, 'AAAAAAAA-0000-4000-8000-000000000000')).toBe('aaaaaaaa-0000-4000-8000-000000000000');
    expect(decode(sha256hex, 'a'.repeat(64))).toBe('a'.repeat(64));
    expect(decode(isoTime, '2026-12-08T00:17:59.116944+00:00')).toBe('2026-12-08T00:17:59.116944+00:00');
    expect(decode(isoTime, '2026-12-08 00:18:00.156705+00:00')).toBe('2026-12-08 00:18:00.156705+00:00');
    expect(decode(opt(str), undefined)).toBeNull();
  });
  it('rejects wrong types with a path', () => {
    expect(() => decode(obj({ a: obj({ b: int }) }), { a: { b: '1' } })).toThrow(/a\.b: expected finite number/);
    expect(() => decode(uuid, 'not-a-uuid')).toThrow(DecodeError);
    expect(() => decode(sha256hex, 'A'.repeat(64))).toThrow(DecodeError);
    expect(() => decode(isoTime, '2026-12-08T00:17:59')).toThrow(/ISO-8601/);
    expect(() => decode(int, 1.5)).toThrow(/integer/);
    expect(() => decode(int, Number.NaN)).toThrow(DecodeError);
  });
  it('bounds arrays', () => {
    expect(() => decode(arr(int, 2), [1, 2, 3])).toThrow(/<= 2 items/);
  });
  it('drops undeclared fields', () => {
    const out = decode(obj({ a: str }), { a: 'x', secret: '/server/path' }) as Record<string, unknown>;
    expect(out).toEqual({ a: 'x' });
    expect('secret' in out).toBe(false);
  });
});
