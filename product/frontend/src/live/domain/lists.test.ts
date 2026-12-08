import { ok } from 'node:assert/strict';
import { describe, expect, it } from 'vitest';
import { countBy, distinct, filterAudit, filterEvidence, filterIntents, MAX_RENDERED_ROWS, paginate } from './lists';
import samples from '../api/__contract__/mec0402-samples.json';
import { decode } from '../api/decode';
import { AuditList, EvidenceList, IntentList } from '../api/schemas';

const ev = decode(EvidenceList, samples.samples.evidence_list).items;
const intents = decode(IntentList, samples.samples.intent_list).items;
const audit = decode(AuditList, samples.samples.audit).items;

describe('paging', () => {
  it('clamps page and size and never renders more than the bound', () => {
    const items = Array.from({ length: 1000 }, (_, i) => i);
    expect(paginate(items, 1, 10_000).rows.length).toBe(MAX_RENDERED_ROWS);
    expect(paginate(items, 999, 25).page).toBe(40);
    expect(paginate(items, -3, 25).page).toBe(1);
    expect(paginate([], 1, 25)).toMatchObject({ rows: [], pages: 1, total: 0 });
  });
});

describe('filters over live samples', () => {
  it('evidence: text, state and class', () => {
    expect(filterEvidence(ev, { q: '', state: '', cls: '' }).length).toBe(ev.length);
    const one = ev[0];
    ok(one, 'The evidence sample must contain an item');
    expect(filterEvidence(ev, { q: one.raw_sha256.slice(10, 30), state: '', cls: '' }).map((e) => e.evidence_id)).toContain(one.evidence_id);
    expect(filterEvidence(ev, { q: 'no-such-thing-xyz', state: '', cls: '' })).toEqual([]);
    expect(filterEvidence(ev, { q: '', state: 'QUARANTINED', cls: '' }).every((e) => e.state === 'QUARANTINED')).toBe(true);
    expect(filterEvidence(ev, { q: '', state: '', cls: 'GENUINE_VERIFIED' })).toEqual([]);
  });
  it('intents and audit', () => {
    expect(filterIntents(intents, { q: '', state: 'INVALID', subject: '', cls: '' }).every((i) => i.state === 'INVALID')).toBe(true);
    expect(filterIntents(intents, { q: '', state: '', subject: '', cls: 'GENUINE_VERIFIED' })).toEqual([]);
    const [entry] = audit;
    ok(entry, 'The audit sample must contain an entry');
    expect(filterAudit(audit, { q: '', outcome: '', action: entry.action }).length).toBeGreaterThan(0);
  });
  it('distinct and countBy', () => {
    expect(distinct([{ a: 'b' }, { a: 'a' }, { a: 'b' }, { a: null }], (x) => x.a)).toEqual(['a', 'b']);
    expect(countBy(['x', 'y', 'x'], (s) => s)).toEqual([{ key: 'x', n: 2 }, { key: 'y', n: 1 }]);
  });
});
