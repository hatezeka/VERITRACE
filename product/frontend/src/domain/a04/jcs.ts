/**
 * Engine B (browser port) — RFC 8785 JSON Canonicalization Scheme and H_M = SHA-256(JCS(M)).
 *
 * Canonical basis: CRYPTOGRAPHIC_VERIFICATION_SPECIFICATION.md and EVIDENCE_LIFECYCLE_SPECIFICATION.md,
 * mirrored from Package C `veritrace_math.jcs` (commit abc5b7a), including its LOCAL number-admission
 * policy OD-JCS-1 (open). Generic sorted JSON is not JCS; `JSON.parse`/`JSON.stringify` of whole
 * documents are never used (JSON.parse silently keeps the last duplicate member).
 *
 * The parser is the strict, BOUNDED boundary for untrusted manifests and imported packages:
 *  - UTF-8 only, no byte-order mark, invalid UTF-8 rejected (TextDecoder fatal);
 *  - duplicate member names (after unescaping) rejected;
 *  - unpaired surrogates rejected in strings and member names;
 *  - numbers: non-finite and overflow rejected; non-zero underflow rejected; integer tokens that
 *    would be silently rounded rejected unless they are the ECMAScript rendering of their double;
 *  - depth, string length, member count and total length bounded (BOUND_EXCEEDED).
 *
 * Serialization follows RFC 8785 §3.2: members sorted by UTF-16 code units (Array#sort default
 * order), primitives rendered by the ECMAScript JSON serializer that RFC 8785 adopts by reference
 * (number → Number::toString, string escaping per JSON.stringify), output UTF-8.
 */
import { sha256, utf8, type Bytes } from './bytes';

export class JcsError extends Error {
  constructor(message: string, readonly kind: 'MALFORMED' | 'DUPLICATE' | 'UNSUPPORTED' | 'BOUND') {
    super(message);
    this.name = 'JcsError';
  }
}

export type JsonValue = null | boolean | number | string | JsonValue[] | { [k: string]: JsonValue };

export interface ParseLimits {
  maxDepth: number;
  maxStringLength: number;
  maxMembers: number;
  maxTextLength: number;
}

export const DEFAULT_LIMITS: ParseLimits = { maxDepth: 64, maxStringLength: 1 << 20, maxMembers: 10_000, maxTextLength: 4 << 20 };

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const NUMBER = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;

function decode(data: Bytes | string): string {
  if (typeof data === 'string') {
    if (data.charCodeAt(0) === 0xfeff) throw new JcsError('byte order mark is not permitted', 'MALFORMED');
    return data;
  }
  if (data.length >= 3 && data[0] === 0xef && data[1] === 0xbb && data[2] === 0xbf) throw new JcsError('byte order mark is not permitted', 'MALFORMED');
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(data);
  } catch {
    throw new JcsError('input is not valid UTF-8', 'MALFORMED');
  }
}

function admitNumber(token: string): number {
  const isFloat = /[.eE]/.test(token);
  const value = Number(token);
  if (!Number.isFinite(value)) throw new JcsError(`number ${token.slice(0, 40)} overflows IEEE 754 double`, 'UNSUPPORTED');
  if (isFloat) {
    const mantissa = token.toLowerCase().split('e', 1)[0]!;
    if (value === 0 && /[1-9]/.test(mantissa)) throw new JcsError(`non-zero number ${token.slice(0, 40)} underflows to zero`, 'UNSUPPORTED');
    return value;
  }
  if (BigInt(token) === BigInt(value)) return value; // exactly representable
  // Above 2^53, JCS itself emits the shortest round-trip digits; accept only that canonical rendering.
  if (String(value) === token) return value;
  throw new JcsError(`integer ${token.slice(0, 40)} is not representable as a double without silent rounding`, 'UNSUPPORTED');
}

/** Parse JSON text at the strict JCS boundary. Throws JcsError. */
export function parseStrict(data: Bytes | string, limits: ParseLimits = DEFAULT_LIMITS): JsonValue {
  if (typeof data !== 'string' && data.length > limits.maxTextLength) throw new JcsError(`input exceeds ${limits.maxTextLength} bytes`, 'BOUND');
  const s = decode(data);
  if (s.length > limits.maxTextLength) throw new JcsError(`input exceeds ${limits.maxTextLength} characters`, 'BOUND');
  let i = 0;
  const ws = () => {
    while (i < s.length) {
      const c = s.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++;
      else break;
    }
  };
  const fail = (msg: string): never => {
    throw new JcsError(`${msg} at offset ${i}`, 'MALFORMED');
  };

  function str(): string {
    if (s[i] !== '"') fail('expected string');
    i++;
    let out = '';
    let start = i;
    for (;;) {
      if (i >= s.length) fail('unterminated string');
      const c = s.charCodeAt(i);
      if (c === 0x22) {
        out += s.slice(start, i);
        i++;
        break;
      }
      if (c < 0x20) fail('unescaped control character in string');
      if (c === 0x5c) {
        out += s.slice(start, i);
        const e = s[i + 1];
        if (e === undefined) fail('unterminated escape');
        const simple: Record<string, string> = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };
        if (e! in simple) {
          out += simple[e!];
          i += 2;
        } else if (e === 'u') {
          const hex = s.slice(i + 2, i + 6);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail('invalid \\u escape');
          out += String.fromCharCode(parseInt(hex, 16));
          i += 6;
        } else fail('invalid escape');
        start = i;
        continue;
      }
      i++;
    }
    if (out.length > limits.maxStringLength) throw new JcsError(`string exceeds ${limits.maxStringLength} code units`, 'BOUND');
    if (LONE_SURROGATE.test(out)) throw new JcsError('string contains an unpaired surrogate', 'UNSUPPORTED');
    return out;
  }

  function value(depth: number): JsonValue {
    ws();
    const c = s[i];
    if (c === '{' || c === '[') {
      if (depth >= limits.maxDepth) throw new JcsError(`nesting depth exceeds ${limits.maxDepth}`, 'BOUND');
    }
    if (c === '{') {
      i++;
      const obj = Object.create(null) as { [k: string]: JsonValue };
      const seen = new Set<string>();
      ws();
      if (s[i] === '}') {
        i++;
        return obj;
      }
      for (;;) {
        ws();
        const k = str();
        if (seen.has(k)) throw new JcsError(`duplicate member name ${JSON.stringify(k.slice(0, 40))}`, 'DUPLICATE');
        seen.add(k);
        if (seen.size > limits.maxMembers) throw new JcsError(`object exceeds ${limits.maxMembers} members`, 'BOUND');
        ws();
        if (s[i] !== ':') fail("expected ':'");
        i++;
        Object.defineProperty(obj, k, { value: value(depth + 1), enumerable: true, writable: false, configurable: false });
        ws();
        if (s[i] === ',') {
          i++;
          continue;
        }
        if (s[i] === '}') {
          i++;
          return obj;
        }
        fail("expected ',' or '}'");
      }
    }
    if (c === '[') {
      i++;
      const arr: JsonValue[] = [];
      ws();
      if (s[i] === ']') {
        i++;
        return arr;
      }
      for (;;) {
        arr.push(value(depth + 1));
        if (arr.length > limits.maxMembers) throw new JcsError(`array exceeds ${limits.maxMembers} elements`, 'BOUND');
        ws();
        if (s[i] === ',') {
          i++;
          continue;
        }
        if (s[i] === ']') {
          i++;
          return arr;
        }
        fail("expected ',' or ']'");
      }
    }
    if (c === '"') return str();
    if (s.startsWith('true', i)) {
      i += 4;
      return true;
    }
    if (s.startsWith('false', i)) {
      i += 5;
      return false;
    }
    if (s.startsWith('null', i)) {
      i += 4;
      return null;
    }
    if (s.startsWith('NaN', i) || s.startsWith('Infinity', i) || s.startsWith('-Infinity', i)) throw new JcsError('non-finite literal is not JSON', 'UNSUPPORTED');
    NUMBER.lastIndex = i;
    const m = NUMBER.exec(s);
    if (!m || m.index !== i || m[0].length === 0) fail('unexpected token');
    i += m![0].length;
    return admitNumber(m![0]);
  }

  const v = value(0);
  ws();
  if (i !== s.length) fail('trailing data');
  return v;
}

function serialize(v: JsonValue, out: string[]): void {
  if (v === null || typeof v === 'boolean') out.push(String(v));
  else if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new JcsError('non-finite number cannot be canonicalized', 'UNSUPPORTED');
    out.push(JSON.stringify(v)); // ES Number::toString; -0 renders as "0" (RFC 8785 §3.2.2.3)
  } else if (typeof v === 'string') {
    if (LONE_SURROGATE.test(v)) throw new JcsError('string contains an unpaired surrogate', 'UNSUPPORTED');
    out.push(JSON.stringify(v));
  } else if (Array.isArray(v)) {
    out.push('[');
    v.forEach((x, n) => {
      if (n) out.push(',');
      serialize(x, out);
    });
    out.push(']');
  } else {
    const keys = Object.keys(v).sort(); // default sort = UTF-16 code unit order (RFC 8785 §3.2.3)
    out.push('{');
    keys.forEach((k, n) => {
      if (n) out.push(',');
      if (LONE_SURROGATE.test(k)) throw new JcsError('member name contains an unpaired surrogate', 'UNSUPPORTED');
      out.push(JSON.stringify(k), ':');
      serialize(v[k]!, out);
    });
    out.push('}');
  }
}

/** RFC 8785 canonical text of an already-parsed value. */
export function canonicalizeValue(v: JsonValue): string {
  const out: string[] = [];
  serialize(v, out);
  return out.join('');
}

/** Strictly parse JSON text and return its RFC 8785 canonical UTF-8 bytes. */
export function canonicalize(data: Bytes | string, limits?: ParseLimits): Bytes {
  return utf8(canonicalizeValue(parseStrict(data, limits)));
}

/** H_M = SHA-256(JCS(M)). */
export async function jcsSha256(data: Bytes | string, limits?: ParseLimits): Promise<Bytes> {
  return sha256(canonicalize(data, limits));
}
