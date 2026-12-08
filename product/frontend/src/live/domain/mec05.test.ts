import { describe, expect, it } from 'vitest';
import samples from '../api/__contract__/mec05-samples.json';
import { decode } from '../api/decode';
import * as M from '../api/mec05';
import { ApiError } from '../api/client';
import {
  COMPLETENESS, CUSTODY_ACTION_STATE, CUSTODY_CHECK_DISPOSITION, EXAMINATION_STATUS, SUPPORT_STATUS, custodyAssurance, custodyKindText,
  custodyProposalProblems, examinationPendingReview, findingPresentation, holderRows, mec05ErrorView, parseSupportingRefs, projectionGraph,
  transitionNoteProblem, transitionOperation, truncationText,
} from './mec05';
import { meaning } from './vocabulary';
import { AUDIT_OUTCOME } from './vocabulary';

const S = (samples as unknown as { samples: Record<string, { body: unknown }> }).samples;
const get = <T>(d: (v: unknown, p: string) => T, k: string) => decode(d, S[k]!.body);

describe('forensic display rules', () => {
  it('findings are examiner assertions and never take the verified tone', () => {
    const f = get(M.FindingCreated, 'forensic.finding');
    const p = findingPresentation(f);
    expect(p.tone).not.toBe('verified');
    expect(p.label).toMatch(/not verified/);
    const forged = findingPresentation({ ...f, verification: 'VERIFIED', support_status: 'INDEPENDENTLY_VERIFIED' });
    expect(forged.tone).not.toBe('verified');
    expect(forged.label).toMatch(/Contradictory/);
  });
  it('COMPLETED and FAILED read "pending independent review" until REVIEWED', () => {
    expect(examinationPendingReview('COMPLETED')).toBe(true);
    expect(examinationPendingReview('FAILED')).toBe(true);
    expect(examinationPendingReview('REVIEWED')).toBe(false);
    expect(meaning(EXAMINATION_STATUS, 'COMPLETED').label).toMatch(/pending independent review/);
    expect(meaning(EXAMINATION_STATUS, 'REVIEWED').tone).not.toBe('verified');
  });
  it('no examination status is mapped to the verified tone or to an incident case', () => {
    for (const v of Object.values(EXAMINATION_STATUS)) { expect(v.tone).not.toBe('verified'); expect(v.label).not.toMatch(/case/i); }
  });
  it('REVIEWED requires forensic.review; other transitions forensic.prepare; note ≥ 10 characters', () => {
    expect(transitionOperation('REVIEWED')).toBe('forensic.review');
    expect(transitionOperation('RUNNING')).toBe('forensic.prepare');
    expect(transitionNoteProblem('too short')).not.toBeNull();
    expect(transitionNoteProblem('long enough note')).toBeNull();
  });
  it('supporting references must be typed uuids', () => {
    const r = parseSupportingRefs('observation:3ee2b78b-a0f0-46b0-bf7d-000000000000, bogus evidence:not-a-uuid');
    expect(r.refs).toEqual(['observation:3ee2b78b-a0f0-46b0-bf7d-000000000000']);
    expect(r.invalid).toEqual(['bogus', 'evidence:not-a-uuid']);
  });
});

describe('provenance display rules', () => {
  it('graph uses only server-returned nodes and edges; conflicted edges stay visible', () => {
    const p = get(M.Projection, 'provenance.graph.conflicted');
    const g = projectionGraph(p);
    expect(g.nodes.length).toBe(p.nodes.length);
    expect(g.edges.length).toBe(p.edges.length);
    expect(g.edges.some((e) => e.support === 'CONFLICTED' && e.disputed)).toBe(true);
    for (const e of g.edges) expect(p.edges.some((x) => x.edge_id === e.id && x.source === e.source && x.target === e.target)).toBe(true);
  });
  it('two nodes with the same digest are never linked by the console', () => {
    const p = get(M.Projection, 'provenance.graph.reverse');
    const twin = { ...p.nodes[0]!, node_id: '00000000-0000-4000-8000-000000000001' };
    const g = projectionGraph({ ...p, nodes: [...p.nodes, twin] });
    expect(g.edges.length).toBe(p.edges.length);
  });
  it('PARTIAL reads "not proof of absence" and every truncation reason has text', () => {
    const p = get(M.Projection, 'provenance.graph.reverse.partial');
    expect(p.completeness).toBe('PARTIAL');
    expect(meaning(COMPLETENESS, p.completeness).label).toMatch(/not proof of absence/);
    for (const t of p.truncated) expect(truncationText(t.reason)).not.toMatch(/Unrecognised/);
    for (const r of M.TRUNCATION_REASONS) expect(truncationText(r)).not.toMatch(/Unrecognised/);
  });
  it('no support status is shown with the verified tone (laboratory)', () => {
    for (const v of Object.values(SUPPORT_STATUS)) expect(v.tone).not.toBe('verified');
  });
});

describe('custody display rules', () => {
  const t = get(M.CustodyTimeline, 'custody.timeline.disputed');
  it('every record is UNSIGNED (PD-04), receipt UNKNOWN (PD-02), verification INCONCLUSIVE at best', () => {
    const a = custodyAssurance(t);
    expect(a.signature).toEqual({ outcome: 'UNSIGNED', keyRef: null });
    expect(a.receipt).toBe('UNKNOWN');
    expect(a.receiptRef).toBeNull();
    expect(a.verification).toBe('INCONCLUSIVE');
    expect(a.notes.record_signature).toMatch(/^UNSIGNED \(PD-04\)/);
    expect(a.notes.receipt_attestation).toMatch(/^BLOCKED \(PD-02\)/);
  });
  it('kinds pass through unchanged', () => {
    expect(custodyKindText('EXAMINATION_HANDOVER')).toEqual({ text: 'EXAMINATION_HANDOVER', recognised: true });
    expect(custodyKindText('ACQUIRED')).toEqual({ text: 'ACQUIRED', recognised: false });
  });
  it('DISPUTED is shown, not styled as an error; no custody state or check is verified', () => {
    expect(meaning(CUSTODY_ACTION_STATE, 'DISPUTED').tone).not.toBe('invalid');
    for (const v of [...Object.values(CUSTODY_ACTION_STATE), ...Object.values(CUSTODY_CHECK_DISPOSITION)]) expect(v.tone).not.toBe('verified');
    expect(meaning(CUSTODY_ACTION_STATE, 'RECORDED').label).toMatch(/unsigned/);
  });
  it('holders come only from the timeline holders[]', () => {
    expect(holderRows(t).map((h) => h.action_id)).toEqual(t.holders.map((h) => h.action_id));
  });
  it('kind-specific proposal checks', () => {
    const none = new Set<string>();
    expect(custodyProposalProblems({ kind: 'TRANSFER', reason: 'move it to the lab' }, none)).toContain('TRANSFER requires a recipient (the recipient records the action).');
    expect(custodyProposalProblems({ kind: 'STORAGE_ASSIGNMENT', reason: 'store it in locker 4' }, none)[0]).toMatch(/storage location/);
    expect(custodyProposalProblems({ kind: 'CORRECTION', reason: 'fix the disputed record', correctsActionId: 'x' }, none)[0]).toMatch(/DISPUTED/);
    expect(custodyProposalProblems({ kind: 'CORRECTION', reason: 'fix the disputed record', correctsActionId: 'x' }, new Set(['x']))).toEqual([]);
    expect(custodyProposalProblems({ kind: 'ESTABLISH', reason: 'initial custody' }, none)).toEqual([]);
    expect(custodyProposalProblems({ kind: 'ESTABLISH', reason: 'short' }, none)[0]).toMatch(/10 characters/);
  });
});

describe('MEC05 error presentation (C4, C8)', () => {
  it('403 and 404 are shown identically unless the server names separation of duties', () => {
    const a = mec05ErrorView(new ApiError('FORBIDDEN', 'Your role is not authorized for this operation.', 403));
    const b = mec05ErrorView(new ApiError('NOT_VISIBLE', 'The resource was not found', 404));
    expect(a.title).toBe('Denied or not found');
    expect(a).toEqual(b);
    expect(mec05ErrorView(new ApiError('FORBIDDEN', 'the requester or recipient cannot decide this action', 403)).title).toMatch(/separation of duties/);
  });
  it('422 shows the Engine G reason and a bounded witness list', () => {
    const v = mec05ErrorView(new ApiError('REJECTED', 'CYCLE: derived_from would create a cycle', 422, 'PROVENANCE_REJECTED', 'c1', { reason: 'CYCLE', witness: ['a', 'b', 'a'] }));
    expect(v.detail).toEqual({ reason: 'CYCLE', witness: ['a', 'b', 'a'] });
  });
  it('409 never suggests an automatic retry', () => {
    expect(mec05ErrorView(new ApiError('CONFLICT', 'stale revision', 409)).body).toMatch(/nothing is retried automatically/);
  });
  it('audit NOT_FOUND outcome is recognised (C3)', () => {
    expect(meaning(AUDIT_OUTCOME, 'NOT_FOUND').recognised).toBe(true);
  });
});
