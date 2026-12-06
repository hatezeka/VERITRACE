/**
 * Engine F (browser port) — Ed25519 manifest-signature verification through the PLATFORM WebCrypto
 * implementation (no Ed25519 arithmetic is implemented here). Canonical message (EVIDENCE_LIFECYCLE
 * "Byte and proof contract", Package C `veritrace_math.signature`):
 *
 *     ASCII("VERITRACE/MANIFEST/v1") ‖ 0x00 ‖ H_M (32 binary bytes) = 54 bytes
 *
 * A VALID result means only that the signature verifies under the supplied public key bytes. Signer
 * trust is a separate check against an independently configured trust store (PD-04 open).
 *
 * If WebCrypto Ed25519 is unavailable (insecure context or older engine) the result is INDETERMINATE
 * with reason PLATFORM_UNSUPPORTED — never VALID. Edge-case acceptance (small-order / non-canonical
 * encodings) follows the platform library; differences from OpenSSL are measured against Wycheproof
 * in the test suite and recorded, not hidden (Package C OD-ED-1).
 */
import { parseDigest, utf8, type Bytes } from './bytes';
import { mk, type Check } from './outcomes';

export const MANIFEST_DOMAIN = 'VERITRACE/MANIFEST/v1';
export const PUBLIC_KEY_SIZE = 32;
export const SIGNATURE_SIZE = 64;

export function manifestSigningMessage(manifestDigest: Bytes | string): Bytes {
  const d = parseDigest(manifestDigest);
  const domain = utf8(MANIFEST_DOMAIN);
  const out = new Uint8Array(domain.length + 1 + d.length);
  out.set(domain, 0);
  out[domain.length] = 0x00;
  out.set(d, domain.length + 1);
  return out;
}

let supportCache: Promise<boolean> | null = null;

/** Feature-detect WebCrypto Ed25519 verification (raw public-key import). */
export function ed25519Supported(): Promise<boolean> {
  supportCache ??= (async () => {
    try {
      if (typeof globalThis.crypto?.subtle?.importKey !== 'function') return false;
      // RFC 8032 §7.1 TEST 1 public key; import only.
      const pk = new Uint8Array([215, 90, 152, 1, 130, 177, 10, 183, 213, 75, 254, 211, 201, 100, 7, 58, 14, 225, 114, 243, 218, 166, 35, 37, 175, 2, 26, 104, 247, 7, 81, 26]);
      await crypto.subtle.importKey('raw', pk, { name: 'Ed25519' }, false, ['verify']);
      return true;
    } catch {
      return false;
    }
  })();
  return supportCache;
}

/** Generic pure-Ed25519 verification with strict length decoding first. */
export async function verifyEd25519(publicKey: Bytes, message: Bytes, signature: Bytes, name = 'ed25519_signature'): Promise<Check> {
  if (publicKey.length !== PUBLIC_KEY_SIZE) return mk(name, 'INDETERMINATE', 'MALFORMED_REFERENCE', `public key must be ${PUBLIC_KEY_SIZE} bytes`, 'BROWSER_COMPUTED');
  if (signature.length !== SIGNATURE_SIZE) return mk(name, 'INDETERMINATE', 'MALFORMED_INPUT', `signature must be ${SIGNATURE_SIZE} bytes`, 'BROWSER_COMPUTED');
  if (!(await ed25519Supported())) return mk(name, 'INDETERMINATE', 'PLATFORM_UNSUPPORTED', 'WebCrypto Ed25519 is not available in this browser context; signature not evaluated', 'NOT_EVALUATED');
  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey('raw', new Uint8Array(publicKey), { name: 'Ed25519' }, false, ['verify']);
  } catch (e) {
    return mk(name, 'INDETERMINATE', 'MALFORMED_REFERENCE', `public key rejected by the platform: ${e instanceof Error ? e.name : 'error'}`, 'BROWSER_COMPUTED');
  }
  let ok: boolean;
  try {
    ok = await crypto.subtle.verify({ name: 'Ed25519' }, key, new Uint8Array(signature), new Uint8Array(message));
  } catch {
    ok = false;
  }
  return ok
    ? mk(name, 'VALID', 'MATCH', 'signature verifies under the supplied public key; signer trust not evaluated', 'BROWSER_COMPUTED')
    : mk(name, 'INVALID', 'INVALID_SIGNATURE', 'signature does not verify', 'BROWSER_COMPUTED');
}

export async function verifyManifestSignature(publicKey: Bytes, manifestDigest: Bytes | string, signature: Bytes): Promise<Check> {
  let message: Bytes;
  try {
    message = manifestSigningMessage(manifestDigest);
  } catch (e) {
    return mk('ed25519_signature', 'INDETERMINATE', 'MALFORMED_INPUT', `manifest digest: ${e instanceof Error ? e.message : 'malformed'}`, 'BROWSER_COMPUTED');
  }
  return verifyEd25519(publicKey, message, signature);
}
