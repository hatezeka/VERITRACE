/**
 * Custody continuity presentation (DASH-04, SM-07, CAP-11-01/02).
 *
 * Derives display findings from a SUPPLIED custody timeline. It does not verify signatures or
 * receipts; outcomes shown come from the timeline. Rules follow SM-07: an action needs the exact
 * item version and a prior record; receipt is never inferred from sending; disputed parallel
 * claims are preserved (EVIDENCE_PROVENANCE_GRAPH_MODEL custody_successor policy).
 */
import { CHECK_OUTCOME, CUSTODY_STATE, parseToken } from './forensics';
import type { CustodyEventVM } from './forensicViewModels';

export type LinkFinding =
  | 'LINKED'
  | 'GENESIS'
  | 'MISSING_PREDECESSOR'
  | 'PARALLEL_CLAIM'
  | 'TIMELINE_INCONSISTENT'
  | 'VERSION_MISMATCH';

export const LINK_LABEL: Record<LinkFinding, string> = {
  LINKED: 'Linked to recorded predecessor',
  GENESIS: 'First recorded action',
  MISSING_PREDECESSOR: 'Predecessor missing from timeline',
  PARALLEL_CLAIM: 'Parallel claim on the same predecessor',
  TIMELINE_INCONSISTENT: 'Recorded before its predecessor',
  VERSION_MISMATCH: 'Predecessor is for a different evidence version',
};

export interface EventAssessment {
  event: CustodyEventVM;
  link: LinkFinding;
  signature: 'VALID' | 'INVALID' | 'UNTRUSTED' | 'MISSING' | 'UNAVAILABLE' | 'INDETERMINATE' | 'NOT_APPLICABLE' | 'UNRECOGNISED';
  state: string;
  receiptInferred: false;
  notes: string[];
}

export type Continuity = 'CONTINUOUS_AS_RECORDED' | 'BROKEN' | 'DISPUTED' | 'INCOMPLETE' | 'EMPTY';
export const CONTINUITY_META: Record<Continuity, { label: string; tone: 'neutral' | 'invalid' | 'missing' | 'uncertain' | 'unavailable'; description: string }> = {
  CONTINUOUS_AS_RECORDED: { label: 'Continuous as recorded', tone: 'neutral', description: 'Every action links to a recorded predecessor. Recorded continuity is not independent verification of custody.' },
  BROKEN: { label: 'Broken chain', tone: 'invalid', description: 'At least one action references a predecessor that is absent, out of order or for another version.' },
  DISPUTED: { label: 'Disputed', tone: 'missing', description: 'A dispute or parallel claim exists. Both claims are preserved.' },
  INCOMPLETE: { label: 'Incomplete timeline', tone: 'unavailable', description: 'The supplier marked this timeline incomplete; continuity cannot be concluded.' },
  EMPTY: { label: 'No observable actions', tone: 'uncertain', description: 'No custody actions are observable within the submitted scope.' },
};

/** Chronological order with stable tie-breaking (time, then id). Unparseable times sort last. */
export function orderEvents(events: readonly CustodyEventVM[]): CustodyEventVM[] {
  const t = (e: CustodyEventVM) => {
    const v = Date.parse(e.at);
    return Number.isNaN(v) ? Number.POSITIVE_INFINITY : v;
  };
  return [...events].sort((a, b) => t(a) - t(b) || a.id.localeCompare(b.id));
}

export function assessTimeline(events: readonly CustodyEventVM[], complete: boolean): { continuity: Continuity; assessments: EventAssessment[]; counts: Record<LinkFinding, number>; signatureFailures: number } {
  const ordered = orderEvents(events);
  const byId = new Map(ordered.map((e) => [e.id, e]));
  const claims = new Map<string, number>();
  for (const e of ordered) if (e.predecessorId) claims.set(e.predecessorId, (claims.get(e.predecessorId) ?? 0) + 1);
  const counts = { LINKED: 0, GENESIS: 0, MISSING_PREDECESSOR: 0, PARALLEL_CLAIM: 0, TIMELINE_INCONSISTENT: 0, VERSION_MISMATCH: 0 } as Record<LinkFinding, number>;
  let signatureFailures = 0;
  let disputed = false;
  const assessments = ordered.map((e, i): EventAssessment => {
    const notes: string[] = [];
    let link: LinkFinding;
    if (!e.predecessorId) link = i === 0 ? 'GENESIS' : 'MISSING_PREDECESSOR';
    else {
      const p = byId.get(e.predecessorId);
      if (!p) link = 'MISSING_PREDECESSOR';
      else if (p.evidenceVersion !== e.evidenceVersion || p.evidenceId !== e.evidenceId) link = 'VERSION_MISMATCH';
      else if (Date.parse(p.at) > Date.parse(e.at)) link = 'TIMELINE_INCONSISTENT';
      else if ((claims.get(e.predecessorId) ?? 0) > 1) link = 'PARALLEL_CLAIM';
      else link = 'LINKED';
    }
    if (link === 'MISSING_PREDECESSOR' && !e.predecessorId && i > 0) notes.push('No predecessor reference recorded although earlier actions exist');
    counts[link] += 1;
    const sigP = parseToken(CHECK_OUTCOME, e.signature.outcome);
    const signature = sigP.value ?? 'UNRECOGNISED';
    if (signature !== 'VALID' && signature !== 'NOT_APPLICABLE') signatureFailures += 1;
    const st = parseToken(CUSTODY_STATE, e.state);
    if (st.value === 'DISPUTED' || link === 'PARALLEL_CLAIM') disputed = true;
    if (e.transfer && e.transfer.receipt !== 'OBSERVED') notes.push(e.transfer.receipt === 'UNKNOWN' ? 'Receipt status unknown — not inferred from release' : 'Receipt not observed — not inferred from release');
    return { event: e, link, signature, state: st.value ?? 'UNRECOGNISED', receiptInferred: false, notes };
  });
  let continuity: Continuity;
  if (ordered.length === 0) continuity = 'EMPTY';
  else if (!complete) continuity = 'INCOMPLETE';
  else if (counts.MISSING_PREDECESSOR || counts.TIMELINE_INCONSISTENT || counts.VERSION_MISMATCH) continuity = 'BROKEN';
  else if (disputed) continuity = 'DISPUTED';
  else continuity = 'CONTINUOUS_AS_RECORDED';
  return { continuity, assessments, counts, signatureFailures };
}
