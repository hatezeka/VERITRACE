/**
 * DASH-01..DASH-16 integration inventory (F03 §12–§13). Single source for the live navigation, the
 * section status banners and docs/cloud/package-f/f03/F03_DASHBOARD_INVENTORY.json.
 *
 * Classification rule: a section is LIVE only when every canonical capability it presents has a connected
 * operation on the qualified backend. One working endpoint does not make a section live. The labels are
 * F03 engineering inventory labels, not product statuses, and are shown in the UI only as integration
 * status ("Integration: …"), never as a verification outcome.
 *
 * Baseline: MEC04.02 (b70c1af0ba56bfada13df6faade7bfa9e3a850ef, product tree dfb7b9c4…) plus, since F03.01, the
 * published MEC05 candidate (ce489385145c542d5632a876d0c9be9d9988379d, product tree 8e0b1d30…, mec05.v1). The MEC05
 * classifications were recalculated against the COMPLETE canonical capability statements
 * (docs/product/PRODUCT_CAPABILITY_REGISTER.json), not against the routes that happen to exist.
 */
import type { RouteKey } from '../api/endpoints';

/** Canonical section identities (same union as app/sections.ts; cross-checked in inventory.test.ts). */
export type SectionId =
  | 'DASH-01' | 'DASH-02' | 'DASH-03' | 'DASH-04' | 'DASH-05' | 'DASH-06' | 'DASH-07' | 'DASH-08'
  | 'DASH-09' | 'DASH-10' | 'DASH-11' | 'DASH-12' | 'DASH-13' | 'DASH-14' | 'DASH-15' | 'DASH-16';

export type Integration =
  | 'LIVE_GENUINE' | 'LIVE_LABORATORY' | 'PARTIALLY_INTEGRATED' | 'CONTROLLED_FIXTURE' | 'BACKEND_UNAVAILABLE' | 'NOT_IMPLEMENTED';

export type CapabilityStatus = 'CONNECTED' | 'PARTIAL' | 'NOT_AVAILABLE';

export interface SectionInventory {
  id: SectionId;
  name: string;
  slug: string;
  integration: Integration;
  /** Reference implementation in the controlled-fixture console (A01–A04), if any. */
  fixtureReference: 'A01' | 'A02' | 'A03' | 'A04' | null;
  capabilities: ReadonlyArray<{ id: string; status: CapabilityStatus; note: string }>;
  /** Routes the live view calls. */
  routes: readonly RouteKey[];
  /** The live view is listed for a principal holding ANY of these server-issued operations. */
  visibleWith: readonly string[];
  /** State-changing actions offered (each re-authorized by the server). */
  actions: ReadonlyArray<{ route: RouteKey; operation: string; label: string }>;
  dependencies: ReadonlyArray<{ owner: string; requirement: string }>;
  limitation: string;
  tests: readonly string[];
  /**
   * Capabilities presented as a nested sub-view that are NOT in this section's canonical capability list. They do
   * not change the canonical classification. Only DASH-02 uses this (Digital Forensics, decision AD-F03-01).
   */
  supporting?: ReadonlyArray<{ id: string; status: CapabilityStatus; note: string; decision: string }>;
}

/** AD-F03-01 (authorized for the scoped laboratory UI, 2026-12-08): Digital Forensics is a nested Evidence Vault view. */
export const AD_F03_01 = 'AD-F03-01: Digital Forensics is a nested Evidence Vault section; the sixteen canonical dashboard sections are unchanged and examinations are never incident cases (DASH-05).';

const cap = (id: string, status: CapabilityStatus, note: string) => ({ id, status, note });

export const INVENTORY: readonly SectionInventory[] = [
  {
    id: 'DASH-01', name: 'Command', slug: 'command', integration: 'PARTIALLY_INTEGRATED', fixtureReference: 'A01',
    capabilities: [
      cap('CAP-21-01', 'NOT_AVAILABLE', 'Engine I multidimensional trust outcomes are not exposed by the product API.'),
      cap('CAP-21-02', 'NOT_AVAILABLE', 'Independent risk representation is not exposed by the product API.'),
      cap('CAP-23-03', 'PARTIAL', 'Live counts of evidence, commitment classes, packages and verification dispositions only.'),
    ],
    routes: ['evidence.list', 'registry.intents', 'package.list'],
    visibleWith: ['evidence.read', 'registry.read', 'package.read'],
    actions: [],
    dependencies: [
      { owner: 'F01 / Master Engineering', requirement: 'Engine I trust-outcome projection (per-dimension, no aggregate score).' },
      { owner: 'SOC-CTI.01', requirement: 'Incident and alert summaries for the command overview.' },
    ],
    limitation: 'Shows only counts the caller may read. No trust score, risk level or incident summary is shown because none is exposed.',
    tests: ['live-console › command shows only live counts and labels missing summaries'],
  },
  {
    id: 'DASH-02', name: 'Evidence Vault', slug: 'evidence-vault', integration: 'PARTIALLY_INTEGRATED', fixtureReference: 'A02',
    capabilities: [
      cap('CAP-08-01', 'PARTIAL', 'Original objects are published with read-back verification; encryption at rest and derived objects are not implemented (MEC03 known limitation).'),
      cap('CAP-08-02', 'CONNECTED', 'Exact-version metadata, digests and audited original retrieval.'),
      cap('CAP-08-03', 'NOT_AVAILABLE', 'Retention and holds are blocked by PD-02.'),
    ],
    routes: ['evidence.list', 'evidence.detail', 'evidence.submit', 'evidence.content', 'registry.request', 'package.request',
      'forensic.list', 'forensic.detail', 'forensic.create', 'forensic.assign', 'forensic.scope', 'forensic.transition', 'forensic.run', 'forensic.run_detail',
      'forensic.finding', 'forensic.derived', 'forensic.derived_content', 'forensic.timeline_preview', 'forensic.timeline_publish', 'forensic.export', 'forensic.history'],
    visibleWith: ['evidence.read', 'evidence.submit', 'forensic.read'],
    actions: [
      { route: 'evidence.submit', operation: 'evidence.submit', label: 'Submit evidence' },
      { route: 'evidence.content', operation: 'evidence.read_original', label: 'Download original (audited)' },
      { route: 'registry.request', operation: 'registry.request', label: 'Request Registry commitment' },
      { route: 'package.request', operation: 'package.request', label: 'Prepare verification package' },
      { route: 'forensic.create', operation: 'forensic.prepare', label: 'Register forensic examination' },
      { route: 'forensic.assign', operation: 'forensic.prepare', label: 'Assign or revoke examiner' },
      { route: 'forensic.scope', operation: 'forensic.prepare', label: 'Add evidence to examination scope (digest fixed)' },
      { route: 'forensic.transition', operation: 'forensic.prepare', label: 'Change examination status (REVIEWED needs forensic.review)' },
      { route: 'forensic.run', operation: 'forensic.prepare', label: 'Start or reproduce run' },
      { route: 'forensic.finding', operation: 'forensic.prepare', label: 'Record finding (examiner assertion)' },
      { route: 'forensic.derived', operation: 'forensic.prepare', label: 'Register derived artifact' },
      { route: 'forensic.derived_content', operation: 'forensic.read', label: 'Download derived artifact (checksum agreement only)' },
      { route: 'forensic.timeline_publish', operation: 'forensic.adjudicate', label: 'Publish timeline revision' },
      { route: 'forensic.export', operation: 'forensic.read', label: 'Download examination export (no original bytes)' },
    ],
    dependencies: [
      { owner: 'Master Engineering', requirement: 'Server-side pagination and filtering for GET /api/v1/evidence (currently fixed LIMIT 100).' },
      { owner: 'MEC06', requirement: 'Encrypted vault objects, retention and holds (PD-02).' },
    ],
    limitation: 'The list returns at most the 100 most recent items; filtering and paging happen in the browser over that window. Derived forensic objects are stored by MEC05 (laboratory); vault encryption at rest, retention and holds are still absent.',
    tests: ['live-console › evidence vault list, filter, detail and digests', 'live-console › evidence submission with progress, replay and conflict', 'live-console › original download is an attachment, never rendered',
      'mec05-console › forensic examination lifecycle (create, replay, idempotency conflict, scope, run, reproduce, finding, derived, timeline, export)',
      'mec05-console › stale revision 409 and reviewer is not an examiner'],
    supporting: [
      { id: 'CAP-09-01', status: 'PARTIAL', decision: 'AD-F03-01', note: 'Examination registration, assignments, fixed-digest scope, reproducible runs with tool observations, derived artifacts with lineage, independent review and export are connected (laboratory). Incident linkage waits for P25; unsupported-examination stop/resume is server-only.' },
      { id: 'CAP-09-02', status: 'PARTIAL', decision: 'AD-F03-01', note: 'Timeline preview and published revisions order only what intervals permit; findings are unsigned examiner assertions (PD-04), so "signed/reviewed findings" is not met.' },
    ],
  },
  {
    id: 'DASH-03', name: 'Evidence Provenance', slug: 'evidence-provenance', integration: 'PARTIALLY_INTEGRATED', fixtureReference: 'A02',
    capabilities: [
      cap('CAP-10-01', 'CONNECTED', 'Typed append with Engine G validation: APPENDED, DUPLICATE, CONFLICT or a 422 rejection with reason and witness; disputes create conflicts without rewriting the graph; conflict review with raiser separation (laboratory).'),
      cap('CAP-10-02', 'PARTIAL', 'Bounded projection with depth, node and fan-out budgets, direction and edge types, PARTIAL completeness with truncation reasons, unavailable nodes, conflicts and projection digest. Missing: time scope, and a snapshot/checkpoint token for authorized continuation of a PARTIAL projection (BR-F0301-01). No list-projections route.'),
    ],
    routes: ['evidence.list', 'evidence.detail', 'registry.intent', 'provenance.lookup', 'provenance.graph', 'provenance.append', 'provenance.dispute', 'provenance.conflicts', 'provenance.review', 'provenance.consistency'],
    visibleWith: ['evidence.read', 'provenance.read'],
    actions: [
      { route: 'provenance.append', operation: 'provenance.append', label: 'Assert typed edge' },
      { route: 'provenance.dispute', operation: 'provenance.append', label: 'Dispute edge' },
      { route: 'provenance.review', operation: 'provenance.append', label: 'Review conflict (not by its raiser)' },
    ],
    dependencies: [
      { owner: 'MEC05 / F01 (Engine G)', requirement: 'Snapshot or checkpoint continuation of PARTIAL projections and a time-scope filter (BR-F0301-01).' },
      { owner: 'MEC05', requirement: 'A list-projections route; until it exists the console shows "unavailable — no list route" (BR-F0301-02).' },
    ],
    limitation: 'Engine G projection from the MEC05 laboratory: edges are attributed assertions, not facts. PARTIAL is not proof of absence. The MEC04.02 integrity lineage remains available beside it and is computed only from stored identifiers.',
    tests: ['live-console › provenance lineage uses only stored identifiers',
      'mec05-console › projection with PARTIAL truncation reasons, conflicted edge and table alternative',
      'mec05-console › Engine G 422 rejection shows reason; custody_successor is never offered'],
  },
  {
    id: 'DASH-04', name: 'Chain of Custody', slug: 'chain-of-custody', integration: 'PARTIALLY_INTEGRATED', fixtureReference: 'A02',
    capabilities: [
      cap('CAP-11-01', 'PARTIAL', 'Attributable custody actions against the expected predecessor with idempotency, distinct approval, named executor, decline, challenge and correction are connected (laboratory). Records are UNSIGNED (PD-04) and the independent custody check is INCONCLUSIVE at best, so "verify" is not met.'),
      cap('CAP-11-02', 'PARTIAL', 'Distinct approval with optional expiry is connected. Receipt attestation is BLOCKED (PD-02); package-transfer binding and observed receipt are not implemented.'),
    ],
    routes: ['custody.timeline', 'custody.propose', 'custody.pending', 'custody.action', 'custody.decide', 'custody.record', 'custody.decline', 'custody.challenge', 'evidence.list'],
    visibleWith: ['custody.read'],
    actions: [
      { route: 'custody.propose', operation: 'custody.request', label: 'Propose custody action' },
      { route: 'custody.decide', operation: 'custody.approve', label: 'Approve or deny (not a party)' },
      { route: 'custody.record', operation: 'custody.request', label: 'Record (named executor)' },
      { route: 'custody.decline', operation: 'custody.request', label: 'Decline (named recipient)' },
      { route: 'custody.challenge', operation: 'custody.approve', label: 'Challenge recorded action (not a party)' },
    ],
    dependencies: [
      { owner: 'PD-04 (P16/P24)', requirement: 'Per-record custody signatures; until then every record is UNSIGNED and custody-check is INCONCLUSIVE at best.' },
      { owner: 'PD-02 (P18/P21/P35)', requirement: 'Receipt attestation of external disclosure (CC-3 BLOCKED).' },
      { owner: 'MEC05', requirement: 'Per-evidence custody summary route; GET /custody/actions lists open actions only (BR-F0301-04).' },
    ],
    limitation: 'Custody records are unsigned application assertions (PD-04). Receipt attestation is BLOCKED (PD-02). The open-actions list is not a per-evidence summary. Holders come only from the custody timeline, never from the audit log.',
    tests: ['mec05-console › custody establish, distinct approval, record, transfer, decline, challenge and correction',
      'mec05-console › UNSIGNED and PD-02 labels; custody check never verified'],
  },
  {
    id: 'DASH-05', name: 'Incident Management', slug: 'incident-management', fixtureReference: 'A02',
    integration: 'PARTIALLY_INTEGRATED',
    capabilities: [
      cap('CAP-15-01', 'PARTIAL', 'Case listing, details and lifecycle transitions. Case creation remains API-only.'),
      cap('CAP-15-02', 'PARTIAL', 'Exact evidence references, findings, review and custody handoff requests. Custody transfer stays in its own workflow.'),
    ],
    routes: ['incident.list', 'incident.detail', 'incident.action', 'incident.custody.propose'],
    visibleWith: ['incident.read'],
    actions: [
      { route: 'incident.action', operation: 'incident.manage', label: 'Advance an incident' },
      { route: 'incident.action', operation: 'incident.close.approve', label: 'Review an incident' },
      { route: 'incident.custody.propose', operation: 'custody.request', label: 'Propose custody for approved handoff evidence' },
    ],
    dependencies: [],
    limitation: 'Incident results use the current tenant and server-issued permissions.',
    tests: ['live incident API decodes lists and submits exact revisions'],
  },
  {
    id: 'DASH-06', name: 'SOC', slug: 'soc', fixtureReference: 'A03', integration: 'PARTIALLY_INTEGRATED',
    capabilities: [
      cap('CAP-13-01', 'PARTIAL', 'Current events are listed by source with links to exact revisions.'),
      cap('CAP-13-02', 'NOT_AVAILABLE', 'Rule preparation and window controls remain available through the product API.'),
      cap('CAP-14-01', 'PARTIAL', 'State-filtered alerts and permitted lifecycle actions.'),
      cap('CAP-14-02', 'NOT_AVAILABLE', 'Coverage adjudication remains available through the product API.'),
    ],
    routes: ['soc.event.list', 'soc.event.detail', 'soc.alert.list', 'soc.alert.detail', 'soc.alert.action'],
    visibleWith: ['soc.event.read', 'soc.alert.read'],
    actions: [{ route: 'soc.alert.action', operation: 'soc.alert.triage', label: 'Change alert state' }],
    dependencies: [],
    limitation: 'Event and alert results use server-enforced tenant scope. Window evaluation and coverage controls remain API-only.',
    tests: ['SOC list pages use server cursors and send versioned alert actions'],
  },
  {
    id: 'DASH-07', name: 'Threat Intelligence', slug: 'threat-intelligence', fixtureReference: 'A03', integration: 'PARTIALLY_INTEGRATED',
    capabilities: [
      cap('CAP-16-01', 'PARTIAL', 'Read exact STIX versions and carry out independent activation and revocation.'),
      cap('CAP-16-02', 'NOT_AVAILABLE', 'Source assessment remains available through the product API.'),
      cap('CAP-16-03', 'PARTIAL', 'Read matches filtered by the server for the active principal.'),
      cap('CAP-17-02', 'PARTIAL', 'Observe read-only BCBCTI status and reconcile exact manifest and artifact versions.'),
    ],
    routes: ['cti.version', 'cti.action', 'cti.matches', 'cti.match', 'cti.grants', 'cti.grant.request', 'cti.grant.decision',
      'bcbcti.observations', 'bcbcti.observe', 'bcbcti.reconcile'],
    visibleWith: ['cti.read', 'cti.match.read', 'bcbcti.audience.read', 'bcbcti.read'],
    actions: [
      { route: 'cti.action', operation: 'cti.activate', label: 'Activate version' },
      { route: 'cti.action', operation: 'cti.revoke', label: 'Revoke version' },
      { route: 'cti.grant.request', operation: 'bcbcti.audience.request', label: 'Request internal visibility grant' },
      { route: 'cti.grant.decision', operation: 'bcbcti.audience.approve', label: 'Review internal visibility grant' },
      { route: 'bcbcti.observe', operation: 'bcbcti.status.execute', label: 'Observe read-only status' },
      { route: 'bcbcti.reconcile', operation: 'bcbcti.read', label: 'Observe manifest and artifact' },
    ],
    dependencies: [],
    limitation: 'TLP:RED activation requires approved source authority. External TAR verification requires independent Registry and chain evidence.',
    tests: ['Threat intelligence console uses current audience and displays separate manifest, artifact and TAR outcomes'],
  },
  {
    id: 'DASH-08', name: 'Artificial Intelligence', slug: 'artificial-intelligence', fixtureReference: 'A03',
    integration: 'BACKEND_UNAVAILABLE',
    capabilities: ['CAP-18-02', 'CAP-18-03', 'CAP-19-01', 'CAP-19-02', 'CAP-20-01', 'CAP-20-02']
      .map((id) => cap(id, 'NOT_AVAILABLE', 'This capability is unavailable in the live Artificial Intelligence view.')),
    routes: [], visibleWith: [], actions: [],
    dependencies: [{ owner: 'F02', requirement: 'Live result views and qualified inference. The product API can record evidence-bound ML availability.' }],
    limitation: 'The live console has yet to connect to this product area.',
    tests: ['live-console › unconnected sections show no data and state the dependency'],
  },
  {
    id: 'DASH-09', name: 'Registry', slug: 'registry', integration: 'LIVE_LABORATORY', fixtureReference: 'A03',
    capabilities: [
      cap('CAP-12-01', 'CONNECTED', 'Commitment request with durable intent (laboratory; genuine writes are not authorized in F03).'),
      cap('CAP-12-02', 'CONNECTED', 'TAR id, version, receipt id and transaction references from stored bindings.'),
      cap('CAP-12-03', 'CONNECTED', 'Attempts timeline, ambiguous outcomes, read-only reconciliation.'),
      cap('CAP-12-04', 'CONNECTED', 'Per-dimension assurance, chain bindings, read-only requalification with original INVALID retained.'),
    ],
    routes: ['registry.intents', 'registry.intent', 'registry.reconcile', 'registry.requalify', 'batch.list'],
    visibleWith: ['registry.read'],
    actions: [
      { route: 'registry.reconcile', operation: 'registry.reconcile', label: 'Queue read-only reconciliation' },
      { route: 'registry.requalify', operation: 'registry.requalify', label: 'Requalify read-only' },
    ],
    dependencies: [{ owner: 'Codex Local', requirement: 'Publication of the genuine MEC04.02 laboratory evidence (block 2 transaction, REQUALIFIED_BOUND record) for a recorded-evidence view.' }],
    limitation: 'Live laboratory integration. In this session the upstream is the labelled TEST DOUBLE; genuine results appear only when the deployment declares GENUINE_LAB.',
    tests: ['live-console › registry intents, assurance dimensions and bindings', 'live-console › requalification is a separate linked record; original INVALID retained', 'live-console › simulated commitments are never shown as genuine'],
  },
  {
    id: 'DASH-10', name: 'Independent Verification', slug: 'independent-verification', integration: 'LIVE_LABORATORY', fixtureReference: 'A04',
    capabilities: [
      cap('CAP-22-01', 'CONNECTED', 'Producer-hosted diagnostic run of the independent verifier with per-check results.'),
      cap('CAP-22-02', 'CONNECTED', 'Anchored/simulated-anchor profiles; genuine anchoring only with a declared GENUINE network.'),
      cap('CAP-22-03', 'CONNECTED', 'Released package download with server-declared SHA-256 checked in the browser, verifier identity and CLI reproduction command.'),
    ],
    routes: ['package.list', 'package.detail', 'package.approve', 'package.verify', 'package.download'],
    visibleWith: ['package.read', 'package.verify'],
    actions: [
      { route: 'package.approve', operation: 'package.approve', label: 'Approve package (separation of duties)' },
      { route: 'package.verify', operation: 'package.verify', label: 'Run verifier (diagnostic)' },
      { route: 'package.download', operation: 'package.release', label: 'Download package' },
    ],
    dependencies: [{ owner: 'F01 / Master Engineering', requirement: 'Package format alignment for in-browser (A04) verification of laboratory v0 packages.' }],
    limitation: 'The in-console run is producer-hosted and labelled as a diagnostic. Recipient-side verification uses the CLI on the downloaded package.',
    tests: ['live-console › package lifecycle: prepare, server-side separation of duties, approve, verify, download'],
  },
  {
    id: 'DASH-11', name: 'Reports', slug: 'reports', integration: 'PARTIALLY_INTEGRATED', fixtureReference: 'A04',
    capabilities: [
      cap('CAP-23-02', 'CONNECTED', 'Scoped evidence package preparation and release review.'),
      cap('CAP-23-03', 'NOT_AVAILABLE', 'Incident, trust and audit reports are not exposed.'),
      cap('CAP-23-05', 'NOT_AVAILABLE', 'Competition/adoption dossier is not exposed.'),
    ],
    routes: ['package.list', 'package.detail'],
    visibleWith: ['package.read'],
    actions: [],
    dependencies: [{ owner: 'Master Engineering', requirement: 'Report entity API (ENT-REPORT lifecycle) for incident, trust and audit reports.' }],
    limitation: 'Only verification packages are reports in MEC04.02.',
    tests: ['live-console › reports lists packages only and labels missing report types'],
  },
  {
    id: 'DASH-12', name: 'Audit', slug: 'audit', integration: 'PARTIALLY_INTEGRATED', fixtureReference: 'A04',
    capabilities: [
      cap('CAP-23-01', 'PARTIAL', 'Security and custody audit trail with server-side filters (action prefix, outcome, resource) and a before_seq cursor, committed denials, and server hash-chain verification. Purpose and policy-version fields are not in the audit entry contract (BR-F0301-05).'),
      cap('CAP-11-01', 'PARTIAL', 'Custody actions appear in the audit trail. The custody capability itself stays PARTIAL: records are unsigned (PD-04) and custody verification is INCONCLUSIVE at best.'),
    ],
    routes: ['audit.list'],
    visibleWith: ['audit.read'],
    actions: [],
    dependencies: [{ owner: 'Master Engineering', requirement: 'Purpose and policy-version fields in audit entries (BR-F0301-05).' }],
    limitation: 'Server-filtered pages of at most 200 entries with a cursor. Holders are never derived from audit entries.',
    tests: ['live-console › audit chain status and entries', 'mec05-console › audit server filters and cursor show custody entries and NOT_FOUND outcome'],
  },
  {
    id: 'DASH-13', name: 'Assets', slug: 'assets', integration: 'BACKEND_UNAVAILABLE', fixtureReference: 'A01',
    capabilities: [cap('CAP-04-01', 'NOT_AVAILABLE', 'No asset API.'), cap('CAP-04-02', 'NOT_AVAILABLE', 'No asset alias API.'), cap('CAP-05-01', 'NOT_AVAILABLE', 'Collector enrolment is MEC06 scope.')],
    routes: [], visibleWith: [], actions: [],
    dependencies: [{ owner: 'MEC06 / Master Engineering', requirement: 'Asset registry and collector enrolment API.' }],
    limitation: 'No backend is published.',
    tests: ['live-console › unconnected sections show no data and state the dependency'],
  },
  {
    id: 'DASH-14', name: 'Organizations', slug: 'organizations', integration: 'BACKEND_UNAVAILABLE', fixtureReference: 'A01',
    capabilities: [cap('CAP-02-01', 'PARTIAL', 'Only the signed-in tenant slug is known (from /auth/me).'), cap('CAP-02-02', 'NOT_AVAILABLE', 'No membership management API.'), cap('CAP-03-02', 'NOT_AVAILABLE', 'No policy API.')],
    routes: [], visibleWith: [], actions: [],
    dependencies: [{ owner: 'Master Engineering', requirement: 'Organization/tenant metadata and membership API.' }],
    limitation: 'Only the current tenant context is shown (in the header). No organization data exists to display.',
    tests: ['live-console › unconnected sections show no data and state the dependency'],
  },
  {
    id: 'DASH-15', name: 'Users and Roles', slug: 'users-and-roles', integration: 'PARTIALLY_INTEGRATED', fixtureReference: 'A01',
    capabilities: [
      cap('CAP-01-01', 'CONNECTED', 'Authentication and session scoping (login, logout, expiry, revocation).'),
      cap('CAP-01-02', 'NOT_AVAILABLE', 'No identity lifecycle (enrol, suspend, revoke) API.'),
      cap('CAP-02-02', 'NOT_AVAILABLE', 'No membership management API.'),
      cap('CAP-03-01', 'CONNECTED', 'Server-issued effective operations for the signed-in principal.'),
      cap('CAP-03-02', 'PARTIAL', 'Separation of duties is enforced on package approval; no general SoD view.'),
    ],
    routes: ['identity.users', 'auth.me'],
    visibleWith: ['identity.read'],
    actions: [],
    dependencies: [{ owner: 'Master Engineering', requirement: 'Identity lifecycle and membership API.' }],
    limitation: 'Read-only principal list and the signed-in principal’s effective operations.',
    tests: ['live-console › users and effective operations'],
  },
  {
    id: 'DASH-16', name: 'System Health', slug: 'system-health', integration: 'PARTIALLY_INTEGRATED', fixtureReference: 'A04',
    capabilities: [
      cap('CAP-24-01', 'NOT_AVAILABLE', 'Environment preparation is not a runtime view.'),
      cap('CAP-24-02', 'CONNECTED', 'Live readiness, work queue states and recent jobs.'),
      cap('CAP-24-03', 'CONNECTED', 'Registry/RPC upstream kind, pins and genesis observation.'),
      cap('CAP-24-04', 'NOT_AVAILABLE', 'Backup/restore status is not exposed by the API.'),
    ],
    routes: ['system.health'],
    visibleWith: ['health.read'],
    actions: [],
    dependencies: [{ owner: 'Codex Local / Master Engineering', requirement: 'Backup and restore status projection.' }],
    limitation: 'Live dependency and queue state only.',
    tests: ['live-console › system health shows upstream kind and pins'],
  },
];

export function inventoryFor(id: SectionId): SectionInventory {
  const s = INVENTORY.find((x) => x.id === id);
  if (!s) throw new Error(`unknown section ${id}`);
  return s;
}

export function integrationCounts(): Record<Integration, number> {
  const c: Record<Integration, number> = { LIVE_GENUINE: 0, LIVE_LABORATORY: 0, PARTIALLY_INTEGRATED: 0, CONTROLLED_FIXTURE: 0, BACKEND_UNAVAILABLE: 0, NOT_IMPLEMENTED: 0 };
  for (const s of INVENTORY) c[s.integration]++;
  return c;
}

export const INTEGRATION_LABEL: Record<Integration, string> = {
  LIVE_GENUINE: 'Live — genuine',
  LIVE_LABORATORY: 'Live — laboratory',
  PARTIALLY_INTEGRATED: 'Partially integrated',
  CONTROLLED_FIXTURE: 'Controlled fixture',
  BACKEND_UNAVAILABLE: 'Backend unavailable',
  NOT_IMPLEMENTED: 'Not implemented',
};
