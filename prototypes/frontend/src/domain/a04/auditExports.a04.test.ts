/**
 * DASH-12 audit-segment recomputation against digests recorded by the Python generator
 * (rfc8785 + hashlib), and local export helpers (CSV injection, determinism, size bound).
 */
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import audit from '../../data/adapters/synthetic/a04/auditFixtures.json';
import { AUDIT_SCOPE_NOTE, entryDigest, verifyAuditSegment, type AuditEntryRecord, type AuditSegment, type AuditCheckpoint } from './auditChain';
import { buildReport, csvCell, MAX_REPORT_BYTES, REPORT_DISCLAIMER, ReportTooLarge, toCsv } from './exports';

const entries = audit.entries as AuditEntryRecord[];
const segs = audit.segments as AuditSegment[];
const cps = audit.checkpoints as AuditCheckpoint[];
const run = (id: string) => verifyAuditSegment(segs.find((s) => s.segmentId === id)!, entries.filter((e) => e.segment === id), cps.find((c) => c.segmentId === id) ?? null);

describe('A04 audit segment integrity (local, scoped)', () => {
  it('recomputes the Python-recorded entry digests for every unaltered, unredacted entry', async () => {
    const altered = new Set(['AUD-SYN-ALPHA05-003']);
    let n = 0;
    for (const e of entries) {
      if (e.integrity.redacted || altered.has(e.auditId)) continue;
      expect(await entryDigest(e), e.auditId).toBe(e.integrity.entryDigest);
      n++;
    }
    expect(n).toBeGreaterThan(30);
  });
  it('classifies each illustrative segment deterministically', async () => {
    const want: Record<string, [string, string, string]> = {
      'AUD-SEG-ALPHA-01': ['CONTINUOUS_AGAINST_CHECKPOINT', 'VALID', 'MATCH'],
      'AUD-SEG-ALPHA-02': ['GAP', 'MISSING', 'MISSING_EVIDENCE'],
      'AUD-SEG-ALPHA-03': ['DUPLICATE', 'INDETERMINATE', 'MALFORMED_INPUT'],
      'AUD-SEG-ALPHA-04': ['CONFLICT', 'INDETERMINATE', 'CONFLICTING_EVIDENCE'],
      'AUD-SEG-ALPHA-05': ['INVALID_CHAIN', 'INVALID', 'CONTENT_MISMATCH'],
      'AUD-SEG-ALPHA-06': ['UNAVAILABLE', 'UNAVAILABLE', 'EXTERNAL_UNAVAILABLE'],
      'AUD-SEG-ALPHA-07': ['PARTIAL_PROJECTION', 'INDETERMINATE', 'MISSING_REFERENCE'],
      'AUD-SEG-BRAVO-01': ['CONTINUOUS_NO_CHECKPOINT', 'MISSING', 'MISSING_REFERENCE'],
    };
    for (const [id, [cls, outcome, reason]] of Object.entries(want)) {
      const r = await run(id);
      expect([r.integrityClass, r.check.outcome, r.check.reason], id).toEqual([cls, outcome, reason]);
      expect(r.scope).toBe(AUDIT_SCOPE_NOTE);
    }
    expect((await run('AUD-SEG-ALPHA-02')).missingSequences).toEqual([4]);
    expect((await run('AUD-SEG-ALPHA-05')).check.detail).toMatch(/sequence 3/);
  });
  it('detects truncation only against a checkpoint, and never claims VALID without one', async () => {
    const seg = segs.find((s) => s.segmentId === 'AUD-SEG-ALPHA-01')!;
    const all = entries.filter((e) => e.segment === seg.segmentId);
    const cp = cps.find((c) => c.segmentId === seg.segmentId)!;
    const truncated = await verifyAuditSegment({ ...seg, declaredLength: null }, all.slice(0, -2), cp);
    expect(truncated.check.outcome).toBe('INVALID');
    const noCp = await verifyAuditSegment({ ...seg, declaredLength: null }, all.slice(0, -2), null);
    expect(noCp.check.outcome).toBe('MISSING');
  });
  it('detects any edit to a recorded entry', async () => {
    const seg = segs.find((s) => s.segmentId === 'AUD-SEG-ALPHA-01')!;
    const all = entries.filter((e) => e.segment === seg.segmentId).map((e) => structuredClone(e));
    all[5]!.outcomeKind = 'DENIED';
    expect((await verifyAuditSegment(seg, all, null)).check).toMatchObject({ outcome: 'INVALID' });
  });
  it('contains no secrets and no free-form credential material', () => {
    expect(JSON.stringify(audit)).not.toMatch(/password|secret|token|BEGIN [A-Z ]*KEY|api[_-]?key/i);
  });
});

describe('A04 local exports', () => {
  it('neutralises spreadsheet formula injection and quotes every cell', () => {
    for (const bad of ['=HYPERLINK("http://x")', '+1', '-2+3', '@SUM(A1)', '\t=1', '\r=1']) expect(csvCell(bad).startsWith(`"'`)).toBe(true);
    expect(csvCell('plain "quoted"')).toBe('"plain ""quoted"""');
    expect(csvCell(null)).toBe('""');
    expect(csvCell(42)).toBe('"42"');
    const csv = toCsv([{ key: 'a', label: 'A' }], [{ a: 'x\ny' }], ['synthetic']);
    expect(csv).toBe('"# synthetic"\r\n"A"\r\n"x\ny"\r\n');
  });
  it('is deterministic except runtime metadata, with an independently checkable content digest', async () => {
    const content = { b: [1, 2], a: { z: 'é', y: null } };
    const one = await buildReport(content, () => new Date('2026-12-06T00:00:00Z'));
    const two = await buildReport(content, () => new Date('2026-12-07T00:00:00Z'));
    expect(one.envelope.contentSha256).toBe(two.envelope.contentSha256);
    expect(one.envelope.content).toEqual(two.envelope.content);
    expect(one.envelope.runtime.generatedAt).not.toBe(two.envelope.runtime.generatedAt);
    const canonical = `{"a":{"y":null,"z":"é"},"b":[1,2],"disclaimer":${JSON.stringify(REPORT_DISCLAIMER)}}`;
    expect(one.envelope.contentSha256).toBe(createHash('sha256').update(canonical, 'utf8').digest('hex'));
    expect(one.text).not.toMatch(/certified by|digitally signed by|is admissible/i);
    expect(REPORT_DISCLAIMER).toMatch(/Not signed, not certified, not court-admissible/);
  });
  it('refuses reports above the size bound', async () => {
    await expect(buildReport({ big: 'x'.repeat(MAX_REPORT_BYTES) })).rejects.toBeInstanceOf(ReportTooLarge);
  });
});
