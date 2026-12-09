/**
 * DASH-12 local audit-segment recomputation (PROTOTYPE integrity model; see auditFixtures.json):
 *
 *     entryDigest_i = SHA-256(JCS(entry_i without "integrity"))
 *     head_i        = SHA-256(head_(i-1) ‖ entryDigest_i),   head_0 = 0^32
 *
 * SCOPE: the recomputation covers ONLY the entries delivered to this browser for one synthetic
 * segment. It is not a tamper-proof guarantee: without an independently trusted checkpoint, tail
 * truncation or a full recomputation by whoever produced the segment cannot be excluded. The
 * production audit encoding, chain scope and checkpoint signing are not defined (ENT-AUDIT, P11/P23).
 *
 * Deterministic precedence (most severe first): UNAVAILABLE (nothing to evaluate) → INVALID_CHAIN →
 * CONFLICT → GAP → DUPLICATE → PARTIAL_PROJECTION → CONTINUOUS (internally / against checkpoint).
 */
import { bytesToHex, digestsEqual, parseDigest, sha256, utf8, type Bytes } from './bytes';
import { canonicalizeValue, type JsonValue } from './jcs';
import { mk, type Check } from './outcomes';

export const AUDIT_INTEGRITY_CLASSES = [
  'CONTINUOUS_AGAINST_CHECKPOINT', 'CONTINUOUS_NO_CHECKPOINT', 'GAP', 'DUPLICATE', 'CONFLICT', 'INVALID_CHAIN', 'UNAVAILABLE', 'PARTIAL_PROJECTION',
] as const;
export type AuditIntegrityClass = (typeof AUDIT_INTEGRITY_CLASSES)[number];

export const AUDIT_SCOPE_NOTE =
  'Local recomputation over the entries of this synthetic segment visible in this browser only. Not a tamper-proof guarantee, not a production audit encoding, and not evidence of completeness outside the segment.';

export interface AuditIntegrityRef {
  entryDigest: string;
  previousHead: string;
  recordedHead: string;
  redacted: boolean;
}
export interface AuditEntryRecord {
  auditId: string;
  segment: string;
  sequence: number;
  tenant: string;
  time: string;
  actorPrincipal: string | null;
  actorRole: string;
  action: string | null;
  target: string | null;
  purpose: string | null;
  policy: string | null;
  outcomeKind: 'RECORDED' | 'ATTEMPTED' | 'DENIED' | 'FAILED' | 'SIMULATED';
  correlationId: string | null;
  beforeRef: string | null;
  afterRef: string | null;
  detail: string | null;
  integrity: AuditIntegrityRef;
}
export interface AuditSegment {
  segmentId: string;
  tenant: string;
  illustrates: string;
  availability: 'AVAILABLE' | 'UNAVAILABLE';
  declaredLength: number | null;
  stream: string;
}
export interface AuditCheckpoint {
  segmentId: string;
  length: number;
  head: string;
  basis: string;
}

export interface EntryFinding {
  auditId: string;
  sequence: number;
  digestRecomputed: string | null;
  digestMatches: boolean | null;
  linkMatches: boolean | null;
  note: string;
}
export interface SegmentIntegrity {
  segmentId: string;
  integrityClass: AuditIntegrityClass;
  check: Check;
  entries: EntryFinding[];
  missingSequences: number[];
  duplicateSequences: number[];
  conflictingSequences: number[];
  redactedSequences: number[];
  computedHead: string | null;
  scope: string;
}

const entryBody = (e: AuditEntryRecord): JsonValue => {
  const { integrity: _ignored, ...rest } = e;
  void _ignored;
  return rest as unknown as JsonValue;
};

export async function entryDigest(e: AuditEntryRecord): Promise<string> {
  return bytesToHex(await sha256(utf8(canonicalizeValue(entryBody(e)))));
}

const B = 'BROWSER_COMPUTED' as const;

export async function verifyAuditSegment(seg: AuditSegment, delivered: readonly AuditEntryRecord[], checkpoint: AuditCheckpoint | null): Promise<SegmentIntegrity> {
  const base = { segmentId: seg.segmentId, scope: AUDIT_SCOPE_NOTE };
  if (seg.availability === 'UNAVAILABLE') {
    return { ...base, integrityClass: 'UNAVAILABLE', check: mk('audit_chain', 'UNAVAILABLE', 'EXTERNAL_UNAVAILABLE', 'segment entries could not be retrieved; unavailability does not establish tampering', 'NOT_EVALUATED'), entries: [], missingSequences: [], duplicateSequences: [], conflictingSequences: [], redactedSequences: [], computedHead: null };
  }
  const bySeq = new Map<number, AuditEntryRecord[]>();
  for (const e of delivered) bySeq.set(e.sequence, [...(bySeq.get(e.sequence) ?? []), e]);
  const seqs = [...bySeq.keys()].sort((a, b) => a - b);
  const top = Math.max(seg.declaredLength ?? 0, seqs.at(-1) ?? 0);
  const missing: number[] = [];
  for (let i = 1; i <= top; i++) if (!bySeq.has(i)) missing.push(i);

  const findings: EntryFinding[] = [];
  const duplicates: number[] = [];
  const conflicts: number[] = [];
  const redacted: number[] = [];
  let invalidAt: number | null = null;
  let prev: Bytes = new Uint8Array(32);
  for (const s of seqs) {
    const group = bySeq.get(s)!;
    const digests = await Promise.all(group.map((e) => (e.integrity.redacted ? Promise.resolve(null) : entryDigest(e))));
    const distinct = new Set(group.map((e, i) => `${digests[i] ?? 'redacted'}|${e.integrity.entryDigest}`));
    if (group.length > 1) (distinct.size === 1 ? duplicates : conflicts).push(s);
    const e = group[0]!;
    const d = digests[0] ?? null;
    let digestMatches: boolean | null = null;
    let linkMatches: boolean | null = null;
    let note: string;
    if (e.integrity.redacted) {
      redacted.push(s);
      note = 'content not in this projection; recorded integrity reference shown, digest not recomputable';
    } else {
      digestMatches = digestsEqual(parseDigest(d), parseDigest(e.integrity.entryDigest));
      if (!digestMatches && invalidAt === null) invalidAt = s;
      note = digestMatches ? 'entry digest recomputed and matches the recorded reference' : 'recomputed entry digest differs from the recorded reference';
    }
    // Link check: previous head must equal the head recomputed (or recorded) for the preceding position.
    if (!missing.some((m) => m < s)) {
      linkMatches = digestsEqual(parseDigest(e.integrity.previousHead), prev);
      if (!linkMatches && invalidAt === null && !conflicts.includes(s)) invalidAt = s;
    }
    const recordedHead = parseDigest(e.integrity.recordedHead);
    if (!e.integrity.redacted && digestMatches) {
      const recomputed = await sha256(parseDigest(e.integrity.previousHead), parseDigest(d));
      if (!digestsEqual(recomputed, recordedHead) && invalidAt === null) invalidAt = s;
    }
    prev = recordedHead;
    findings.push({ auditId: e.auditId, sequence: s, digestRecomputed: d, digestMatches, linkMatches, note: group.length > 1 ? `${note}; ${group.length} records delivered for this position` : note });
  }
  const computedHead = seqs.length ? bytesToHex(prev) : null;
  const common = { ...base, entries: findings, missingSequences: missing, duplicateSequences: duplicates, conflictingSequences: conflicts, redactedSequences: redacted, computedHead };

  if (invalidAt !== null) return { ...common, integrityClass: 'INVALID_CHAIN', check: mk('audit_chain', 'INVALID', 'CONTENT_MISMATCH', `first integrity failure at sequence ${invalidAt}`, B) };
  if (conflicts.length) return { ...common, integrityClass: 'CONFLICT', check: mk('audit_chain', 'INDETERMINATE', 'CONFLICTING_EVIDENCE', `different records claim sequence ${conflicts.join(', ')}; no record is selected`, B) };
  if (missing.length) return { ...common, integrityClass: 'GAP', check: mk('audit_chain', 'MISSING', 'MISSING_EVIDENCE', `sequence ${missing.join(', ')} absent from the delivered segment`, B) };
  if (duplicates.length) return { ...common, integrityClass: 'DUPLICATE', check: mk('audit_chain', 'INDETERMINATE', 'MALFORMED_INPUT', `identical record delivered more than once for sequence ${duplicates.join(', ')}; collapsed for recomputation`, B) };
  if (redacted.length) return { ...common, integrityClass: 'PARTIAL_PROJECTION', check: mk('audit_chain', 'INDETERMINATE', 'MISSING_REFERENCE', `sequence ${redacted.join(', ')} outside this projection: only recorded references are visible, so the chain is not fully recomputable`, B) };
  if (checkpoint && checkpoint.length === top && digestsEqual(parseDigest(checkpoint.head), prev)) {
    return { ...common, integrityClass: 'CONTINUOUS_AGAINST_CHECKPOINT', check: mk('audit_chain', 'VALID', 'MATCH', `recomputed head equals the synthetic checkpoint head (${checkpoint.basis})`, B) };
  }
  if (checkpoint) return { ...common, integrityClass: 'INVALID_CHAIN', check: mk('audit_chain', 'INVALID', 'CONTENT_MISMATCH', 'recomputed head or length differs from the synthetic checkpoint', B) };
  return { ...common, integrityClass: 'CONTINUOUS_NO_CHECKPOINT', check: mk('audit_chain', 'MISSING', 'MISSING_REFERENCE', 'internally continuous; no trusted checkpoint, so truncation or full recomputation cannot be excluded', B) };
}
