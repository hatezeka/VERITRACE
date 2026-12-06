/**
 * RFC 9162 (Certificate Transparency v2) Merkle tree hash and inclusion-proof verification, used
 * by DASH-09 to recompute a batch root IN THE BROWSER over SYNTHETIC leaves. The output is labelled
 * BROWSER_COMPUTED. It demonstrates membership arithmetic only; it is not an anchoring result.
 *
 *   MTH({})        = SHA-256()
 *   MTH({d0})      = SHA-256(0x00 ‖ d0)
 *   MTH(D[n])      = SHA-256(0x01 ‖ MTH(D[0:k]) ‖ MTH(D[k:n])),  k = largest power of two < n
 *
 * Package C Engine E uses leaf input H_M, i.e. leaf hash = SHA-256(0x00 ‖ H_M).
 */

export type Bytes = Uint8Array;

async function sha256(...parts: Bytes[]): Promise<Bytes> {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const buf = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    buf.set(p, o);
    o += p.length;
  }
  return new Uint8Array(await crypto.subtle.digest('SHA-256', buf));
}

const LEAF = new Uint8Array([0x00]);
const NODE = new Uint8Array([0x01]);

export function hexToBytes(hex: string): Bytes {
  if (!/^(?:[0-9a-f]{2})*$/i.test(hex)) throw new Error('Invalid hex input');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
export function bytesToHex(b: Bytes): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

export const leafHash = (d: Bytes) => sha256(LEAF, d);
const nodeHash = (l: Bytes, r: Bytes) => sha256(NODE, l, r);

function splitPoint(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/** Merkle Tree Hash over leaf inputs (not pre-hashed). */
export async function merkleTreeHash(leaves: readonly Bytes[]): Promise<Bytes> {
  if (leaves.length === 0) return sha256();
  if (leaves.length === 1) return leafHash(leaves[0]!);
  const k = splitPoint(leaves.length);
  return nodeHash(await merkleTreeHash(leaves.slice(0, k)), await merkleTreeHash(leaves.slice(k)));
}

/** Audit path PATH(m, D[n]) per RFC 9162 §2.1.3.1. */
export async function inclusionPath(m: number, leaves: readonly Bytes[]): Promise<Bytes[]> {
  const n = leaves.length;
  if (m < 0 || m >= n) throw new Error('Leaf index out of range');
  if (n === 1) return [];
  const k = splitPoint(n);
  if (m < k) return [...(await inclusionPath(m, leaves.slice(0, k))), await merkleTreeHash(leaves.slice(k))];
  return [...(await inclusionPath(m - k, leaves.slice(k))), await merkleTreeHash(leaves.slice(0, k))];
}

/** Verify an inclusion proof per RFC 9162 §2.1.3.2. Returns false on any malformed input. */
export async function verifyInclusion(leafIndex: number, treeSize: number, leafInput: Bytes, path: readonly Bytes[], root: Bytes): Promise<boolean> {
  if (!Number.isInteger(leafIndex) || !Number.isInteger(treeSize) || leafIndex < 0 || leafIndex >= treeSize) return false;
  let fn = leafIndex;
  let sn = treeSize - 1;
  let r = await leafHash(leafInput);
  for (const p of path) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      r = await nodeHash(p, r);
      if (fn % 2 === 0) {
        while (fn % 2 === 0 && fn !== 0) {
          fn >>= 1;
          sn >>= 1;
        }
      }
    } else {
      r = await nodeHash(r, p);
    }
    fn >>= 1;
    sn >>= 1;
  }
  return sn === 0 && bytesToHex(r) === bytesToHex(root);
}
