/**
 * Byte helpers for A04 local verification (browser and Node WebCrypto).
 *
 * Digest hex is presentation only (CRYPTOGRAPHY_RESEARCH.md): every comparison is on 32 decoded
 * bytes with strict width checking, mirroring Package C `veritrace_math.digest.parse_digest`.
 */

export type Bytes = Uint8Array;

export const DIGEST_SIZE = 32;
const HEX64 = /^[0-9a-fA-F]{64}$/;

export class MalformedDigest extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MalformedDigest';
  }
}

export function hasSubtleCrypto(): boolean {
  return typeof globalThis.crypto !== 'undefined' && typeof globalThis.crypto.subtle?.digest === 'function';
}

export async function sha256(...parts: readonly Bytes[]): Promise<Bytes> {
  if (!hasSubtleCrypto()) throw new Error('WebCrypto SHA-256 is unavailable in this context (requires a secure context)');
  const len = parts.reduce((n, p) => n + p.length, 0);
  const buf = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    buf.set(p, o);
    o += p.length;
  }
  return new Uint8Array(await crypto.subtle.digest('SHA-256', buf));
}

export function bytesToHex(b: Bytes): string {
  let s = '';
  for (const x of b) s += x.toString(16).padStart(2, '0');
  return s;
}

/** Strict even-length hex decoding (any length). Throws on odd length or non-hex characters. */
export function hexToBytes(hex: string): Bytes {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) throw new Error('Invalid hex input');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** Exactly 32 bytes, or exactly 64 hexadecimal characters with no prefix or whitespace. */
export function parseDigest(value: unknown): Bytes {
  // Byte views from another realm (e.g. a test runner) are accepted by shape, then copied.
  if (value instanceof Uint8Array || (ArrayBuffer.isView(value) && Object.prototype.toString.call(value) === '[object Uint8Array]')) {
    const v = value as Uint8Array;
    if (v.length !== DIGEST_SIZE) throw new MalformedDigest(`digest must be ${DIGEST_SIZE} bytes, got ${v.length}`);
    return new Uint8Array(v);
  }
  if (typeof value === 'string') {
    if (!HEX64.test(value)) throw new MalformedDigest('digest hex must be exactly 64 hexadecimal characters');
    return hexToBytes(value);
  }
  throw new MalformedDigest('unsupported digest type');
}

/** Equality over two already-parsed digests (no early exit on the first differing byte). */
export function digestsEqual(a: Bytes, b: Bytes): boolean {
  if (a.length !== DIGEST_SIZE || b.length !== DIGEST_SIZE) return false;
  let d = 0;
  for (let i = 0; i < DIGEST_SIZE; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

const B64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/** Strict standard base64 (RFC 4648 §4, padded). Throws on any other alphabet or padding. */
export function base64ToBytes(b64: string): Bytes {
  if (typeof b64 !== 'string' || !B64.test(b64)) throw new Error('Invalid base64 input');
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToBase64(b: Bytes): string {
  let bin = '';
  for (let i = 0; i < b.length; i += 0x8000) bin += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(bin);
}

export const utf8 = (s: string): Bytes => new TextEncoder().encode(s);
