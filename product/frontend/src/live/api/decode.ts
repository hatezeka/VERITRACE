/**
 * Runtime response validation for the live product API (F03).
 *
 * Dependency-free typed decoders. Every product response passes through a decoder before it reaches
 * presentation code; a response that does not match is rejected as MALFORMED_RESPONSE and is never
 * partially rendered or replaced with a fallback. Unknown extra fields are dropped (only declared fields
 * reach the UI), which also keeps unreviewed server fields (for example filesystem paths) out of view.
 */

export class DecodeError extends Error {
  constructor(readonly path: string, readonly expected: string, readonly got: string) {
    super(`${path || '<root>'}: expected ${expected}, got ${got}`);
    this.name = 'DecodeError';
  }
}

export type Decoder<T> = (value: unknown, path: string) => T;
export type Decoded<D> = D extends Decoder<infer T> ? T : never;

const kind = (v: unknown): string => (v === null ? 'null' : Array.isArray(v) ? 'array' : typeof v);
const MAX_STRING = 1_000_000;

export const str: Decoder<string> = (v, p) => {
  if (typeof v !== 'string') throw new DecodeError(p, 'string', kind(v));
  if (v.length > MAX_STRING) throw new DecodeError(p, `string <= ${MAX_STRING} chars`, `${v.length} chars`);
  return v;
};

export const num: Decoder<number> = (v, p) => {
  if (typeof v !== 'number' || !Number.isFinite(v)) throw new DecodeError(p, 'finite number', kind(v));
  return v;
};

export const int: Decoder<number> = (v, p) => {
  const n = num(v, p);
  if (!Number.isInteger(n)) throw new DecodeError(p, 'integer', String(n));
  return n;
};

export const bool: Decoder<boolean> = (v, p) => {
  if (typeof v !== 'boolean') throw new DecodeError(p, 'boolean', kind(v));
  return v;
};

/** Any JSON value, kept opaque (rendered only as escaped text). */
export const json: Decoder<unknown> = (v) => v;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const uuid: Decoder<string> = (v, p) => {
  const s = str(v, p);
  if (!UUID.test(s)) throw new DecodeError(p, 'UUID', JSON.stringify(s.slice(0, 40)));
  return s.toLowerCase();
};

const HEX64 = /^[0-9a-f]{64}$/;
export const sha256hex: Decoder<string> = (v, p) => {
  const s = str(v, p);
  if (!HEX64.test(s)) throw new DecodeError(p, '64 lowercase hex characters (SHA-256)', JSON.stringify(s.slice(0, 20)));
  return s;
};

export const hex: Decoder<string> = (v, p) => {
  const s = str(v, p);
  if (!/^(0x)?[0-9a-fA-F]*$/.test(s)) throw new DecodeError(p, 'hex string', JSON.stringify(s.slice(0, 20)));
  return s;
};

/** ISO-8601 timestamp. The product emits both `T` and space separators; both are accepted. */
export const isoTime: Decoder<string> = (v, p) => {
  const s = str(v, p);
  if (!/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?([+-]\d{2}:\d{2}|Z)$/.test(s) || Number.isNaN(Date.parse(s.replace(' ', 'T')))) {
    throw new DecodeError(p, 'ISO-8601 timestamp with offset', JSON.stringify(s.slice(0, 40)));
  }
  return s;
};

/** A bounded token such as a state or reason code. Value is kept verbatim; display mapping happens later. */
export const code: Decoder<string> = (v, p) => {
  const s = str(v, p);
  if (!/^[A-Za-z0-9_.:\-]{1,96}$/.test(s)) throw new DecodeError(p, 'status code token', JSON.stringify(s.slice(0, 40)));
  return s;
};

export function literal<const T extends string>(...values: T[]): Decoder<T> {
  return (v, p) => {
    if (typeof v !== 'string' || !(values as string[]).includes(v)) throw new DecodeError(p, values.join(' | '), JSON.stringify(v));
    return v as T;
  };
}

export function nullable<T>(d: Decoder<T>): Decoder<T | null> {
  return (v, p) => (v === null ? null : d(v, p));
}

/** Field may be absent or null; both become null. */
export function opt<T>(d: Decoder<T>): Decoder<T | null> {
  return (v, p) => (v === undefined || v === null ? null : d(v, p));
}

export function arr<T>(d: Decoder<T>, max = 10_000): Decoder<T[]> {
  return (v, p) => {
    if (!Array.isArray(v)) throw new DecodeError(p, 'array', kind(v));
    if (v.length > max) throw new DecodeError(p, `array <= ${max} items`, `${v.length} items`);
    return v.map((x, i) => d(x, `${p}[${i}]`));
  };
}

export function obj<S extends Record<string, Decoder<unknown>>>(shape: S): Decoder<{ [K in keyof S]: Decoded<S[K]> }> {
  return (v, p) => {
    if (typeof v !== 'object' || v === null || Array.isArray(v)) throw new DecodeError(p, 'object', kind(v));
    const out: Record<string, unknown> = {};
    for (const [k, d] of Object.entries(shape)) out[k] = d((v as Record<string, unknown>)[k], p ? `${p}.${k}` : k);
    return out as { [K in keyof S]: Decoded<S[K]> };
  };
}

/** Object with string keys and uniformly decoded values (bounded). */
export function record<T>(d: Decoder<T>, max = 500): Decoder<Record<string, T>> {
  return (v, p) => {
    if (typeof v !== 'object' || v === null || Array.isArray(v)) throw new DecodeError(p, 'object', kind(v));
    const entries = Object.entries(v as Record<string, unknown>);
    if (entries.length > max) throw new DecodeError(p, `<= ${max} keys`, `${entries.length} keys`);
    return Object.fromEntries(entries.map(([k, x]) => [k, d(x, `${p}.${k}`)]));
  };
}

export function decode<T>(d: Decoder<T>, value: unknown): T {
  return d(value, '');
}
