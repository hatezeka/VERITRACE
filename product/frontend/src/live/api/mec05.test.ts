import { describe, expect, it } from 'vitest';
import samples from './__contract__/mec05-samples.json';
import publishedTimeline from './__contract__/mec05/custody_timeline.json';
import publishedCheck from './__contract__/mec05/custody_check.json';
import publishedExport from './__contract__/mec05/examination_export.json';
import { decode, DecodeError } from './decode';
import * as M from './mec05';
import { AuditList } from './schemas';
import { auditQuery, projectionQuery, PROJECTION_CAPS, PROJECTION_DEFAULTS } from './endpoints';
import { kindForStatus } from './client';

type Sample = { status: number; body: unknown };
const S = (samples as unknown as { samples: Record<string, Sample> }).samples;
const body = (k: string) => {
  const s = S[k];
  if (!s) throw new Error(`missing sample ${k}`);
  return structuredClone(s.body) as Record<string, unknown>;
};
const rejects = (d: M.CustodyCheck | unknown, f: () => unknown) => expect(f).toThrow(DecodeError);

describe('MEC05 decoders accept every captured laboratory response (C7)', () => {
  const cases: Array<[string, (v: unknown) => unknown]> = [
    ['forensic.create', (v) => decode(M.ExaminationCreated, v)],
    ['forensic.create.replay', (v) => decode(M.ExaminationCreated, v)],
    ['forensic.assign', (v) => decode(M.ExaminationDetail, v)],
    ['forensic.scope', (v) => decode(M.ExaminationDetail, v)],
    ['forensic.transition', (v) => decode(M.ExaminationDetail, v)],
    ['forensic.transition.completed', (v) => decode(M.ExaminationDetail, v)],
    ['forensic.run', (v) => decode(M.RunCreated, v)],
    ['forensic.run.reproduce', (v) => decode(M.RunCreated, v)],
    ['forensic.run.detail', (v) => decode(M.RunDetail, v)],
    ['forensic.finding', (v) => decode(M.FindingCreated, v)],
    ['forensic.derived', (v) => decode(M.DerivedCreated, v)],
    ['forensic.timeline.preview', (v) => decode(M.ForensicTimeline, v)],
    ['forensic.timeline.publish', (v) => decode(M.ForensicTimeline, v)],
    ['forensic.list', (v) => decode(M.ExaminationList, v)],
    ['forensic.detail', (v) => decode(M.ExaminationDetail, v)],
    ['forensic.export', (v) => decode(M.ForensicExport, v)],
    ['forensic.history', (v) => decode(M.ExaminationHistory, v)],
    ['custody.timeline.empty', (v) => decode(M.CustodyTimeline, v)],
    ['custody.timeline.established', (v) => decode(M.CustodyTimeline, v)],
    ['custody.timeline.disputed', (v) => decode(M.CustodyTimeline, v)],
    ['custody.propose', (v) => decode(M.CustodyActionResponse, v)],
    ['custody.decide', (v) => decode(M.CustodyActionResponse, v)],
    ['custody.record', (v) => decode(M.CustodyActionResponse, v)],
    ['custody.decline', (v) => decode(M.CustodyActionResponse, v)],
    ['custody.challenge', (v) => decode(M.CustodyActionResponse, v)],
    ['custody.action', (v) => decode(M.CustodyActionResponse, v)],
    ['custody.pending', (v) => decode(M.CustodyActionList, v)],
    ['provenance.lookup', (v) => decode(M.NodeView, v)],
    ['provenance.graph', (v) => decode(M.Projection, v)],
    ['provenance.graph.reverse', (v) => decode(M.Projection, v)],
    ['provenance.graph.reverse.partial', (v) => decode(M.Projection, v)],
    ['provenance.graph.conflicted', (v) => decode(M.Projection, v)],
    ['provenance.append.duplicate', (v) => decode(M.EdgeAppended, v)],
    ['provenance.dispute', (v) => decode(M.ConflictCreated, v)],
    ['provenance.review', (v) => decode(M.ConflictReviewed, v)],
    ['provenance.conflicts', (v) => decode(M.ConflictList, v)],
    ['provenance.consistency', (v) => decode(M.Consistency, v)],
    ['audit.filtered', (v) => decode(AuditList, v)],
  ];
  for (const [k, f] of cases) it(k, () => { expect(S[k]!.status).toBeLessThan(300); expect(() => f(body(k))).not.toThrow(); });

  it('published MEC05 samples decode (source digests in __contract__/mec05/MANIFEST.json)', () => {
    expect(decode(M.CustodyTimeline, publishedTimeline).schema).toBe('veritrace.custody-timeline/v1');
    const r = decode(M.CustodyCheckReport, publishedCheck);
    expect(r.disposition).toBe('INCONCLUSIVE');
    expect(r.verified).toBe(false);
    expect(decode(M.ForensicExport, publishedExport).export.contains_original_bytes).toBe(false);
  });
  it('unknown extra fields are dropped and never reach the UI', () => {
    const b = body('custody.timeline.disputed');
    (b as Record<string, unknown>)['server_path'] = '/var/tmp/veritrace-lab/data/objects/x';
    const t = decode(M.CustodyTimeline, b) as Record<string, unknown>;
    expect('server_path' in t).toBe(false);
  });
});

describe('MEC05 negative contract cases (F03_MEC05_INTEGRATION_REQUIREMENTS §5.1)', () => {
  it('wrong or missing api_version is rejected', () => {
    for (const k of ['forensic.detail', 'custody.timeline.disputed', 'provenance.graph.reverse', 'forensic.list']) {
      const b = body(k);
      b['api_version'] = 'mec05.v2';
      expect(() => decode(k.startsWith('forensic.list') ? M.ExaminationList : k.startsWith('forensic') ? M.ExaminationDetail : k.startsWith('custody') ? M.CustodyTimeline : M.Projection, b)).toThrow(DecodeError);
      delete b['api_version'];
      expect(() => decode(k.startsWith('forensic.list') ? M.ExaminationList : k.startsWith('forensic') ? M.ExaminationDetail : k.startsWith('custody') ? M.CustodyTimeline : M.Projection, b)).toThrow(DecodeError);
    }
  });
  it('wrong document schema literal is rejected', () => {
    const t = body('custody.timeline.disputed'); t['schema'] = 'veritrace.custody-timeline/v2';
    rejects(null, () => decode(M.CustodyTimeline, t));
    const p = body('provenance.graph.reverse'); p['schema'] = 'veritrace.provenance-projection/v0';
    rejects(null, () => decode(M.Projection, p));
    const x = body('forensic.export'); (x['export'] as Record<string, unknown>)['schema'] = 'other';
    rejects(null, () => decode(M.ForensicExport, x));
  });
  it('a custody timeline without assurance is rejected', () => {
    const t = body('custody.timeline.disputed'); delete t['assurance'];
    rejects(null, () => decode(M.CustodyTimeline, t));
  });
  it('an unknown custody kind decodes as a token and is passed through, never translated', () => {
    const t = body('custody.timeline.disputed');
    ((t['actions'] as Array<Record<string, unknown>>)[0]!)['kind'] = 'ACQUIRED';
    const d = decode(M.CustodyTimeline, t);
    expect(d.actions[0]!.kind).toBe('ACQUIRED');
  });
  it('a custody check claiming verified: true or VERIFIED is rejected as contradictory', () => {
    const c = structuredClone(publishedCheck) as Record<string, unknown>;
    c['verified'] = true;
    rejects(null, () => decode(M.CustodyCheckReport, c));
    const c2 = structuredClone(publishedCheck) as Record<string, unknown>;
    c2['disposition'] = 'VERIFIED';
    rejects(null, () => decode(M.CustodyCheckReport, c2));
  });
  it('an export that claims to contain original bytes is rejected', () => {
    const x = body('forensic.export'); (x['export'] as Record<string, unknown>)['contains_original_bytes'] = true;
    rejects(null, () => decode(M.ForensicExport, x));
  });
  it('a tool observation must carry basis TOOL_OBSERVATION', () => {
    const r = body('forensic.run.detail'); ((r['observations'] as Array<Record<string, unknown>>)[0]!)['basis'] = 'EXAMINER_ASSERTION';
    rejects(null, () => decode(M.RunDetail, r));
  });
  it('an interval with lo > hi is rejected', () => {
    const p = body('provenance.graph.reverse');
    ((p['nodes'] as Array<Record<string, unknown>>)[0]!)['interval_ms'] = [5, 1];
    rejects(null, () => decode(M.Projection, p));
  });
  it('error statuses: 422 has its own kind (C4); 403/404 keep distinct kinds for the UI to merge (C8)', () => {
    expect(kindForStatus(422)).toBe('REJECTED');
    expect(kindForStatus(400)).toBe('BAD_REQUEST');
    expect(kindForStatus(403)).toBe('FORBIDDEN');
    expect(kindForStatus(404)).toBe('NOT_VISIBLE');
  });
  it('the captured error bodies carry the documented codes', () => {
    expect((body('provenance.append.reverse')['error'] as Record<string, unknown>)['code']).toBe('PROVENANCE_REJECTED');
    expect(S['provenance.append.reverse']!.status).toBe(422);
    expect(S['provenance.append.custody_successor']!.status).toBe(400);
    expect(S['custody.decide.self']!.status).toBe(403);
    expect(S['forensic.detail.missing']!.status).toBe(404);
    expect(S['forensic.create.replay']!.status).toBe(200);
    expect(S['forensic.create.conflict']!.status).toBe(409);
    expect(S['forensic.transition.stale']!.status).toBe(409);
  });
});

describe('query builders', () => {
  it('projection budgets default to 6/500/50 and are clamped to the server caps', () => {
    expect(PROJECTION_DEFAULTS).toEqual({ maxDepth: 6, maxNodes: 500, maxFanout: 50 });
    const q = projectionQuery({ direction: 'reverse', edgeTypes: ['derived_from', 'bogus'], maxDepth: 999, maxNodes: 99999, maxFanout: 0 });
    expect(q).toEqual({ direction: 'reverse', edge_types: 'derived_from', max_depth: String(PROJECTION_CAPS.maxDepth), max_nodes: String(PROJECTION_CAPS.maxNodes), max_fanout: '1' });
  });
  it('audit filters are bounded and always send a limit (so the server returns the cursor)', () => {
    expect(auditQuery({ actionPrefix: 'custody', beforeSeq: 40.7 })).toEqual({ action_prefix: 'custody', outcome: undefined, resource_id: undefined, before_seq: '40', limit: '50' });
    expect(auditQuery({ limit: 1000 })!['limit']).toBe('200');
    expect(auditQuery(undefined)).toBeUndefined();
  });
});
