/**
 * Integrity lineage for one evidence item (DASH-03, partial). Pure and unit tested.
 *
 * Every node and edge comes from an identifier stored by the product (evidence detail response). Nothing
 * is inferred: two artifacts sharing a digest are NOT linked, and no derived-artifact, source or conflict
 * relationship is produced because MEC04.02 records none (that is the M10/Engine G typed graph, MEC05).
 */
import type { EvidenceDetail } from '../api/schemas';

export type LineageNodeKind = 'EVIDENCE' | 'SOURCE' | 'MANIFEST' | 'CHAIN_POSITION' | 'MERKLE_BATCH' | 'REGISTRY_INTENT';
export type LineageEdgeKind = 'ACQUIRED_FROM' | 'DESCRIBED_BY' | 'CHAINED_AT' | 'LEAF_OF' | 'COMMITTED_BY';

export interface LineageNode { id: string; kind: LineageNodeKind; label: string; ref: string; at: string | null }
export interface LineageEdge { from: string; to: string; kind: LineageEdgeKind; basis: string }
export interface Lineage { nodes: LineageNode[]; edges: LineageEdge[]; truncated: boolean; missing: string[] }

export const MAX_INTENT_NODES = 16;

export function buildLineage(ev: EvidenceDetail): Lineage {
  const nodes: LineageNode[] = [];
  const edges: LineageEdge[] = [];
  const missing: string[] = [];
  const evId = `evidence:${ev.evidence_id}`;
  nodes.push({ id: evId, kind: 'EVIDENCE', label: 'Evidence (exact bytes)', ref: ev.raw_sha256, at: ev.received_at });
  const src = `source:${ev.source_id}`;
  nodes.push({ id: src, kind: 'SOURCE', label: `Declared source ${ev.source_id}`, ref: ev.source_id, at: ev.acquired_at });
  edges.push({ from: evId, to: src, kind: 'ACQUIRED_FROM', basis: 'source_id recorded at intake (declared, not independently verified)' });

  if (!ev.manifest) {
    missing.push('Manifest, chain position and batch: the item is not sealed yet.');
    return { nodes, edges, truncated: false, missing };
  }
  const man = `manifest:${ev.manifest.manifest_id}`;
  nodes.push({ id: man, kind: 'MANIFEST', label: 'Signed canonical manifest', ref: ev.manifest.sha256, at: ev.manifest.signed_at });
  edges.push({ from: evId, to: man, kind: 'DESCRIBED_BY', basis: 'manifest.evidence_id = evidence_id' });

  if (ev.chain) {
    const ch = `chain:${ev.chain.stream_id}:${ev.chain.epoch}:${ev.chain.position}`;
    nodes.push({ id: ch, kind: 'CHAIN_POSITION', label: `Hash chain ${ev.chain.stream_id} epoch ${ev.chain.epoch} position ${ev.chain.position}`, ref: ev.chain.head, at: ev.chain.created_at });
    edges.push({ from: man, to: ch, kind: 'CHAINED_AT', basis: 'chain_entry.manifest_id = manifest_id' });
  } else missing.push('Chain position not recorded.');

  const batchNode = ev.batch ? `batch:${ev.batch.batch_id}` : null;
  if (ev.batch && batchNode) {
    nodes.push({ id: batchNode, kind: 'MERKLE_BATCH', label: `Merkle batch (leaf ${ev.batch.leaf_index} of ${ev.batch.size})`, ref: ev.batch.root ?? '', at: ev.batch.sealed_at });
    edges.push({ from: man, to: batchNode, kind: 'LEAF_OF', basis: 'batch_member.manifest_id = manifest_id' });
  } else missing.push('Not a member of a Merkle batch.');

  const intents = ev.registry_intents.slice(0, MAX_INTENT_NODES);
  for (const i of intents) {
    const subjectNode = i.subject_id === ev.manifest.manifest_id ? man : ev.batch && i.subject_id === ev.batch.batch_id ? batchNode : null;
    if (!subjectNode) continue; // the API only returns intents for these two subjects; anything else is not linked
    const n = `intent:${i.intent_id}`;
    nodes.push({ id: n, kind: 'REGISTRY_INTENT', label: `Registry intent (${i.subject_type})`, ref: i.intent_id, at: i.created_at });
    edges.push({ from: subjectNode, to: n, kind: 'COMMITTED_BY', basis: 'reg_intent.subject_id = subject identifier' });
  }
  if (ev.registry_intents.length === 0) missing.push('No Registry commitment requested.');
  return { nodes, edges, truncated: ev.registry_intents.length > MAX_INTENT_NODES, missing };
}
