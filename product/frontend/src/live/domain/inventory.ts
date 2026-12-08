/**
 * DASH-01..DASH-16 integration inventory (F03 §12–§13). Single source for the live navigation, the
 * section status banners and docs/cloud/package-f/f03/F03_DASHBOARD_INVENTORY.json.
 *
 * Classification rule: a section is LIVE only when every canonical capability it presents has a connected
 * operation on the qualified backend. One working endpoint does not make a section live. The labels are
 * F03 engineering inventory labels, not product statuses, and are shown in the UI only as integration
 * status ("Integration: …"), never as a verification outcome.
 *
 * Baseline: MEC04.02 (b70c1af0ba56bfada13df6faade7bfa9e3a850ef, product tree dfb7b9c4…). MEC05 was not
 * published when F03 ran, so no MEC05 endpoint is used.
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
}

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
    routes: ['evidence.list', 'evidence.detail', 'evidence.submit', 'evidence.content', 'registry.request', 'package.request'],
    visibleWith: ['evidence.read', 'evidence.submit'],
    actions: [
      { route: 'evidence.submit', operation: 'evidence.submit', label: 'Submit evidence' },
      { route: 'evidence.content', operation: 'evidence.read_original', label: 'Download original (audited)' },
      { route: 'registry.request', operation: 'registry.request', label: 'Request Registry commitment' },
      { route: 'package.request', operation: 'package.request', label: 'Prepare verification package' },
    ],
    dependencies: [
      { owner: 'Master Engineering', requirement: 'Server-side pagination and filtering for GET /api/v1/evidence (currently fixed LIMIT 100).' },
      { owner: 'MEC06', requirement: 'Encrypted vault objects, derived objects, retention and holds (PD-02).' },
    ],
    limitation: 'The list returns at most the 100 most recent items; filtering and paging happen in the browser over that window.',
    tests: ['live-console › evidence vault list, filter, detail and digests', 'live-console › evidence submission with progress, replay and conflict', 'live-console › original download is an attachment, never rendered'],
  },
  {
    id: 'DASH-03', name: 'Evidence Provenance', slug: 'evidence-provenance', integration: 'PARTIALLY_INTEGRATED', fixtureReference: 'A02',
    capabilities: [
      cap('CAP-10-01', 'NOT_AVAILABLE', 'Typed provenance append (M10/Engine G) is MEC05 scope; MEC05 is unpublished.'),
      cap('CAP-10-02', 'PARTIAL', 'Integrity lineage only: evidence → manifest → chain position → Merkle batch → Registry intents → chain bindings, from actual fields.'),
    ],
    routes: ['evidence.list', 'evidence.detail', 'registry.intent'],
    visibleWith: ['evidence.read'],
    actions: [],
    dependencies: [{ owner: 'MEC05', requirement: 'Published Engine G provenance graph API (nodes, typed edges, conflicts, bounded traversal, truncation).' }],
    limitation: 'This is the integrity lineage the product records, not the M10 typed provenance graph. No edge is inferred; every link comes from a stored identifier.',
    tests: ['live-console › provenance lineage uses only stored identifiers'],
  },
  {
    id: 'DASH-04', name: 'Chain of Custody', slug: 'chain-of-custody', integration: 'BACKEND_UNAVAILABLE', fixtureReference: 'A02',
    capabilities: [
      cap('CAP-11-01', 'NOT_AVAILABLE', 'Custody records are MEC05 scope (unpublished). Reported MEC05 custody records are unsigned; independent custody check is INCONCLUSIVE.'),
      cap('CAP-11-02', 'NOT_AVAILABLE', 'Transfer approval and receipt attestation; attestation is blocked by PD-02.'),
    ],
    routes: [], visibleWith: [], actions: [],
    dependencies: [{ owner: 'MEC05', requirement: 'Published custody API (history, holder, proposal, handover, approval, rejection, dispute, closure, corrections) and custody-check outcome.' }],
    limitation: 'No custody backend is published. Nothing is displayed as custody data.',
    tests: ['live-console › unconnected sections show no data and state the dependency'],
  },
  ...(['DASH-05', 'DASH-06', 'DASH-07', 'DASH-08'] as const).map((id): SectionInventory => {
    const d = {
      'DASH-05': { name: 'Incident Management', slug: 'incident-management', ref: 'A02' as const, caps: ['CAP-15-01', 'CAP-15-02'], owner: 'SOC-CTI.01', req: 'Incident lifecycle and correlation API (P25).' },
      'DASH-06': { name: 'SOC', slug: 'soc', ref: 'A03' as const, caps: ['CAP-13-01', 'CAP-13-02', 'CAP-14-01', 'CAP-14-02'], owner: 'SOC-CTI.01', req: 'Security event query, detection and alert API.' },
      'DASH-07': { name: 'Threat Intelligence', slug: 'threat-intelligence', ref: 'A03' as const, caps: ['CAP-16-01', 'CAP-16-02', 'CAP-16-03', 'CAP-17-02'], owner: 'SOC-CTI.01', req: 'Indicator/STIX API and BCBCTI submission status (no genuine submissions authorized).' },
      'DASH-08': { name: 'Artificial Intelligence', slug: 'artificial-intelligence', ref: 'A03' as const, caps: ['CAP-18-02', 'CAP-18-03', 'CAP-19-01', 'CAP-19-02', 'CAP-20-01', 'CAP-20-02'], owner: 'F02', req: 'ML/NLP/LLM inference API with model identity, citations, abstention and runtime availability.' },
    }[id];
    return {
      id, name: d.name, slug: d.slug, integration: 'BACKEND_UNAVAILABLE', fixtureReference: d.ref,
      capabilities: d.caps.map((c) => cap(c, 'NOT_AVAILABLE', `No ${d.owner} API is published in the qualified product.`)),
      routes: [], visibleWith: [], actions: [],
      dependencies: [{ owner: d.owner, requirement: d.req }],
      limitation: 'No backend is published. The controlled-fixture reference view exists separately and is never mixed into the live console.',
      tests: ['live-console › unconnected sections show no data and state the dependency'],
    };
  }),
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
      cap('CAP-23-01', 'PARTIAL', 'Security audit trail with hash-chain verification; custody audit absent.'),
      cap('CAP-11-01', 'NOT_AVAILABLE', 'Custody actions are MEC05 scope (unpublished).'),
    ],
    routes: ['audit.list'],
    visibleWith: ['audit.read'],
    actions: [],
    dependencies: [{ owner: 'Master Engineering', requirement: 'Audit pagination/filtering server-side (currently the newest 200 entries).' }],
    limitation: 'Newest 200 entries only; filtering happens in the browser over that window.',
    tests: ['live-console › audit chain status and entries'],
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
