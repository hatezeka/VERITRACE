import { ok } from 'node:assert/strict';
import { describe, expect, it } from 'vitest';
import { buildLineage, MAX_INTENT_NODES } from './lineage';
import samples from '../api/__contract__/mec0402-samples.json';
import { decode } from '../api/decode';
import { EvidenceDetail } from '../api/schemas';

const ev = decode(EvidenceDetail, samples.samples.evidence_detail);

describe('integrity lineage', () => {
  it('builds only edges backed by stored identifiers', () => {
    const l = buildLineage(ev);
    const kinds = l.edges.map((e) => e.kind);
    expect(kinds).toContain('DESCRIBED_BY');
    for (const e of l.edges) {
      expect(l.nodes.some((n) => n.id === e.from)).toBe(true);
      expect(l.nodes.some((n) => n.id === e.to)).toBe(true);
      expect(e.basis.length).toBeGreaterThan(5);
    }
  });
  it('an unsealed item has no manifest/chain/batch nodes and says so', () => {
    const l = buildLineage({ ...ev, manifest: null, chain: null, batch: null, registry_intents: [] });
    expect(l.nodes.map((n) => n.kind)).toEqual(['EVIDENCE', 'SOURCE']);
    expect(l.missing[0]).toMatch(/not sealed/);
  });
  it('does not link an intent whose subject is not this manifest or batch', () => {
    const [intent] = ev.registry_intents;
    ok(intent, 'A Registry intent is required in the lineage sample');
    const foreign = { ...intent, intent_id: '00000000-0000-4000-8000-000000000001', subject_id: '00000000-0000-4000-8000-0000000000ff' };
    const l = buildLineage({ ...ev, registry_intents: [foreign] });
    expect(l.nodes.some((n) => n.ref === foreign.intent_id)).toBe(false);
  });
  it('bounds intent nodes and reports truncation', () => {
    const [intent] = ev.registry_intents;
    const manifest = ev.manifest;
    ok(intent && manifest, 'The lineage sample must contain a manifest and an intent');
    const many = Array.from({ length: MAX_INTENT_NODES + 5 }, (_, i) => ({
      ...intent, subject_id: manifest.manifest_id, intent_id: `00000000-0000-4000-8000-${String(i).padStart(12, '0')}`,
    }));
    const l = buildLineage({ ...ev, registry_intents: many });
    expect(l.nodes.filter((n) => n.kind === 'REGISTRY_INTENT').length).toBe(MAX_INTENT_NODES);
    expect(l.truncated).toBe(true);
  });
});
