/**
 * Engine E (browser port) — RFC 9162 §2.1.3 inclusion and §2.1.4 consistency proof verification with
 * STRICT 32-byte node parsing, mirroring Package C `veritrace_math.merkle`. Tree construction reuses the
 * A03 RFC 9162 implementation (`src/domain/merkle.ts`). VERITRACE leaf data is H_M (leaf hash
 * SHA-256(0x00 ‖ H_M)). The proof does not authenticate tree size (OD-MERKLE-1, open).
 */
import { bytesToHex, digestsEqual, parseDigest, sha256, type Bytes } from './bytes';
import { mk, type Check } from './outcomes';
import { merkleTreeHash } from '../merkle';

const LEAF = new Uint8Array([0x00]);
const NODE = new Uint8Array([0x01]);
export const leafHash = (d: Bytes) => sha256(LEAF, d);
const nodeHash = (l: Bytes, r: Bytes) => sha256(NODE, l, r);

/** Proof nodes are parsed strictly (exactly 32 bytes each). */
function parseNodes(proof: unknown): Bytes[] {
  if (!Array.isArray(proof)) throw new Error('proof must be a sequence of nodes');
  return proof.map((p) => parseDigest(p));
}

/** RFC 9162 §2.1.3.2. Throws for structurally invalid proofs. */
export async function rootFromInclusionProof(leafIndex: number, treeSize: number, leaf: Bytes, proof: readonly Bytes[]): Promise<Bytes> {
  if (!Number.isSafeInteger(leafIndex) || !Number.isSafeInteger(treeSize)) throw new Error('index and size must be integers');
  if (leafIndex < 0 || treeSize <= 0 || leafIndex >= treeSize) throw new Error('leaf index outside tree');
  let fn = BigInt(leafIndex);
  let sn = BigInt(treeSize - 1);
  let r = leaf;
  for (const p of proof) {
    if (sn === 0n) throw new Error('extraneous proof node');
    if ((fn & 1n) === 1n || fn === sn) {
      r = await nodeHash(p, r);
      if ((fn & 1n) === 0n) {
        while ((fn & 1n) === 0n && fn !== 0n) {
          fn >>= 1n;
          sn >>= 1n;
        }
      }
    } else {
      r = await nodeHash(r, p);
    }
    fn >>= 1n;
    sn >>= 1n;
  }
  if (sn !== 0n) throw new Error('proof too short for tree size');
  return r;
}

/** Verify an inclusion proof for an already-computed leaf hash against a root. */
export async function verifyInclusionCheck(args: { leafHashValue: Bytes | string; leafIndex: number; treeSize: number; proof: unknown; root: Bytes | string | null }): Promise<Check> {
  const name = 'merkle_inclusion';
  const B = 'BROWSER_COMPUTED' as const;
  if (args.root == null) return mk(name, 'MISSING', 'MISSING_REFERENCE', 'no trusted root supplied', B);
  let root: Bytes;
  try {
    root = parseDigest(args.root);
  } catch (e) {
    return mk(name, 'INDETERMINATE', 'MALFORMED_REFERENCE', `root: ${(e as Error).message}`, B);
  }
  let leaf: Bytes, nodes: Bytes[];
  try {
    leaf = parseDigest(args.leafHashValue);
    nodes = parseNodes(args.proof);
  } catch (e) {
    return mk(name, 'INVALID', 'INVALID_PROOF', `malformed proof element: ${(e as Error).message}`, B);
  }
  let computed: Bytes;
  try {
    computed = await rootFromInclusionProof(args.leafIndex, args.treeSize, leaf, nodes);
  } catch (e) {
    return mk(name, 'INVALID', 'INVALID_PROOF', (e as Error).message, B, { leafIndex: args.leafIndex, treeSize: args.treeSize, proofLength: nodes.length });
  }
  if (!digestsEqual(computed, root)) return mk(name, 'INVALID', 'INVALID_PROOF', 'computed root differs from trusted root', B, { computedRoot: bytesToHex(computed), root: bytesToHex(root) });
  return mk(name, 'VALID', 'MATCH', 'leaf included under the supplied root for the stated size and index', B, { leafIndex: args.leafIndex, treeSize: args.treeSize, root: bytesToHex(root) });
}

/** VERITRACE profile: leaf hash = SHA-256(0x00 ‖ H_M). */
export async function verifyManifestInclusion(args: { manifestDigest: Bytes | string; leafIndex: number; treeSize: number; proof: unknown; root: Bytes | string | null }): Promise<Check> {
  let lh: Bytes;
  try {
    lh = await leafHash(parseDigest(args.manifestDigest));
  } catch (e) {
    return mk('merkle_inclusion', 'INDETERMINATE', 'MALFORMED_INPUT', `manifest digest: ${(e as Error).message}`, 'BROWSER_COMPUTED');
  }
  return verifyInclusionCheck({ ...args, leafHashValue: lh });
}

/** RFC 9162 §2.1.4.2. Throws on any failure. */
async function verifyConsistencyRaw(first: number, second: number, firstHash: Bytes, secondHash: Bytes, path0: Bytes[]): Promise<void> {
  if (!Number.isSafeInteger(first) || !Number.isSafeInteger(second) || first < 0 || second < 0 || first > second) throw new Error('require 0 <= first <= second');
  if (first === 0) throw new Error('consistency from an empty tree is not meaningful');
  if (first === second) {
    if (path0.length) throw new Error('equal sizes require an empty proof');
    if (!digestsEqual(firstHash, secondHash)) throw new Error('equal sizes but roots differ');
    return;
  }
  if (!path0.length) throw new Error('empty consistency proof');
  const path = (first & (first - 1)) === 0 ? [firstHash, ...path0] : path0;
  let fn = BigInt(first - 1);
  let sn = BigInt(second - 1);
  while ((fn & 1n) === 1n) {
    fn >>= 1n;
    sn >>= 1n;
  }
  let fr = path[0]!;
  let sr = path[0]!;
  for (const c of path.slice(1)) {
    if (sn === 0n) throw new Error('extraneous proof node');
    if ((fn & 1n) === 1n || fn === sn) {
      fr = await nodeHash(c, fr);
      sr = await nodeHash(c, sr);
      if ((fn & 1n) === 0n) {
        while ((fn & 1n) === 0n && fn !== 0n) {
          fn >>= 1n;
          sn >>= 1n;
        }
      }
    } else {
      sr = await nodeHash(sr, c);
    }
    fn >>= 1n;
    sn >>= 1n;
  }
  if (sn !== 0n) throw new Error('proof too short');
  if (!digestsEqual(fr, firstHash)) throw new Error('first root mismatch');
  if (!digestsEqual(sr, secondHash)) throw new Error('second root mismatch');
}

export async function verifyConsistencyCheck(args: { firstSize: number; secondSize: number; firstRoot: Bytes | string; secondRoot: Bytes | string; proof: unknown }): Promise<Check> {
  const name = 'merkle_consistency';
  const B = 'BROWSER_COMPUTED' as const;
  let r1: Bytes, r2: Bytes;
  try {
    r1 = parseDigest(args.firstRoot);
    r2 = parseDigest(args.secondRoot);
  } catch (e) {
    return mk(name, 'INDETERMINATE', 'MALFORMED_REFERENCE', (e as Error).message, B);
  }
  let nodes: Bytes[];
  try {
    nodes = parseNodes(args.proof);
  } catch (e) {
    return mk(name, 'INVALID', 'INVALID_PROOF', `malformed proof element: ${(e as Error).message}`, B);
  }
  try {
    await verifyConsistencyRaw(args.firstSize, args.secondSize, r1, r2, nodes);
  } catch (e) {
    return mk(name, 'INVALID', 'INVALID_PROOF', (e as Error).message, B);
  }
  return mk(name, 'VALID', 'MATCH', 'second tree extends first tree', B, { firstSize: args.firstSize, secondSize: args.secondSize });
}

/** RFC 9162 §2.1.4.1 SUBPROOF — used by the fixture generator tests, not by verification. */
export async function consistencyProof(oldSize: number, leaves: readonly Bytes[]): Promise<Bytes[]> {
  const n = leaves.length;
  if (oldSize <= 0 || oldSize > n) throw new Error('old size out of range');
  const split = (k: number) => {
    let p = 1;
    while (p * 2 < k) p *= 2;
    return p;
  };
  async function sub(m: number, d: readonly Bytes[], complete: boolean): Promise<Bytes[]> {
    const len = d.length;
    if (m === len) return complete ? [] : [await merkleTreeHash(d)];
    const k = split(len);
    if (m <= k) return [...(await sub(m, d.slice(0, k), complete)), await merkleTreeHash(d.slice(k))];
    return [...(await sub(m - k, d.slice(k), false)), await merkleTreeHash(d.slice(0, k))];
  }
  return oldSize === n ? [] : sub(oldSize, leaves, true);
}
