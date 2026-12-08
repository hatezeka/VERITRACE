/**
 * Engine D (browser port) — epoch hash chain, exactly as Package C `veritrace_math.hashchain`:
 *
 *     C_0 = 32 zero bytes;  C_i = SHA-256(C_(i-1) ‖ H_Mi)   (two fixed 32-byte inputs, no framing)
 *
 * The tenant/stream/epoch binding lives in a signed checkpoint whose encoding is NOT specified
 * (C01-07, open). Without an independently trusted head the overall result is never VALID:
 * truncation of the tail or a full recomputation cannot be excluded (MISSING / MISSING_REFERENCE).
 */
import { bytesToHex, digestsEqual, parseDigest, sha256, type Bytes } from './bytes';
import { mk, type Check } from './outcomes';

export const GENESIS: Bytes = new Uint8Array(32);

export interface ChainEntry {
  position: number;
  manifestDigest: string;
  previousHead: string;
  head: string;
}

export async function link(previousHead: Bytes, manifestDigest: Bytes): Promise<Bytes> {
  return sha256(parseDigest(previousHead), parseDigest(manifestDigest));
}

export async function buildChain(manifestDigests: readonly string[], initialHead: Bytes = GENESIS): Promise<ChainEntry[]> {
  let prev = parseDigest(initialHead);
  const out: ChainEntry[] = [];
  for (let i = 0; i < manifestDigests.length; i++) {
    const hm = parseDigest(manifestDigests[i]);
    const head = await sha256(prev, hm);
    out.push({ position: i + 1, manifestDigest: bytesToHex(hm), previousHead: bytesToHex(prev), head: bytesToHex(head) });
    prev = head;
  }
  return out;
}

export interface ChainReport {
  overall: Check;
  links: Check[];
  firstFailurePosition: number | null;
  duplicateManifestPositions: number[][];
}

const B = 'BROWSER_COMPUTED' as const;

export async function verifyChain(entries: readonly ChainEntry[], opts: { trustedHead?: string | null; trustedLength?: number | null } = {}): Promise<ChainReport> {
  let prev: Bytes = GENESIS;
  const links: Check[] = [];
  let firstFailure: number | null = null;
  const seen = new Map<string, number[]>();
  for (let n = 0; n < entries.length; n++) {
    const e = entries[n]!;
    const expectedPos = n + 1;
    const name = `chain_link[${expectedPos}]`;
    let r: Check;
    let prevRef: Bytes, hm: Bytes;
    try {
      prevRef = parseDigest(e.previousHead);
      hm = parseDigest(e.manifestDigest);
      parseDigest(e.head);
      const k = bytesToHex(hm);
      seen.set(k, [...(seen.get(k) ?? []), expectedPos]);
      if (e.position !== expectedPos) r = mk(name, 'INVALID', 'INVALID_REFERENCE', `position ${e.position} where ${expectedPos} expected`, B);
      else if (!digestsEqual(prevRef, prev)) r = mk(name, 'INVALID', 'INVALID_REFERENCE', 'previous_head does not equal the preceding head', B, { previousHead: e.previousHead, precedingHead: bytesToHex(prev) });
      else {
        const recomputed = await sha256(prevRef, hm);
        r = digestsEqual(recomputed, parseDigest(e.head))
          ? mk(name, 'VALID', 'MATCH', '', B, { head: e.head })
          : mk(name, 'INVALID', 'CONTENT_MISMATCH', 'head != SHA-256(previous_head || manifest_digest)', B, { recomputed: bytesToHex(recomputed), claimed: e.head });
      }
    } catch (err) {
      r = mk(name, 'INDETERMINATE', 'MALFORMED_INPUT', err instanceof Error ? err.message : 'malformed entry', B);
    }
    links.push(r);
    if (r.outcome !== 'VALID' && firstFailure === null) firstFailure = expectedPos;
    // Continue from the entry's claimed head so later links are judged on their own predecessor reference.
    try {
      prev = parseDigest(e.head);
    } catch {
      /* keep previous */
    }
  }
  const duplicates = [...seen.values()].filter((p) => p.length > 1);
  const finalHead = bytesToHex(prev);
  const n = entries.length;
  if (firstFailure !== null) {
    const bad = links[firstFailure - 1]!;
    return { overall: mk('hash_chain', bad.outcome, bad.reason, `first failure at position ${firstFailure}: ${bad.detail}`, B), links, firstFailurePosition: firstFailure, duplicateManifestPositions: duplicates };
  }
  if (opts.trustedHead == null) {
    return {
      overall: mk('hash_chain', 'MISSING', 'MISSING_REFERENCE', 'links internally consistent; without an independently trusted head, tail truncation or full recomputation cannot be excluded', B, { length: n, head: finalHead }),
      links, firstFailurePosition: null, duplicateManifestPositions: duplicates,
    };
  }
  let trusted: Bytes;
  try {
    trusted = parseDigest(opts.trustedHead);
  } catch (err) {
    return { overall: mk('hash_chain', 'INDETERMINATE', 'MALFORMED_REFERENCE', err instanceof Error ? err.message : 'malformed trusted head', B), links, firstFailurePosition: null, duplicateManifestPositions: duplicates };
  }
  if (opts.trustedLength != null && opts.trustedLength !== n) {
    return { overall: mk('hash_chain', 'INVALID', 'INVALID_REFERENCE', `length ${n} != trusted length ${opts.trustedLength}`, B, { head: finalHead }), links, firstFailurePosition: null, duplicateManifestPositions: duplicates };
  }
  if (!digestsEqual(prev, trusted)) {
    return { overall: mk('hash_chain', 'INVALID', 'CONTENT_MISMATCH', 'final head differs from trusted head', B, { head: finalHead, trustedHead: opts.trustedHead, length: n }), links, firstFailurePosition: null, duplicateManifestPositions: duplicates };
  }
  return { overall: mk('hash_chain', 'VALID', 'MATCH', 'all links valid and final head equals trusted head', B, { head: finalHead, length: n }), links, firstFailurePosition: null, duplicateManifestPositions: duplicates };
}
