/**
 * Synthetic adapter methods for A02 (DASH-02..05).
 *
 * Scope rules here are a PRESENTATION-LAYER SIMULATION derived from the canonical role-capability
 * matrix and the DASH permission rows. They are not tenant isolation or authorization. Hidden and
 * missing records are indistinguishable (both `denied`), and hidden records never contribute to
 * counts.
 */
import { CASE_PROJECTIONS, CUSTODY, EVIDENCE, GAPS, INCIDENTS, INCIDENT_PROJECTIONS, SCALE_SIZES, scaleProjection } from './forensicFixtures';
import { PRINCIPALS } from './fixtures';
import { findGrant, READ_OPS } from '../../../domain/permissions';
import { composeDisposition, parseToken, INCIDENT_STATE, RETENTION_STATE } from '../../../domain/forensics';
import type {
  CustodySummaryVM, CustodyTimelineVM, EvidenceQuery, EvidenceVM, GraphProjectionVM, IncidentVM, ProjectionSummaryVM,
} from '../../../domain/forensicViewModels';
import type { Page, SimulatedScope, ViewResult } from '../../../domain/viewModels';
import type { DataAdapter } from '../types';
import { SECTIONS } from '../../../app/sections';

type Respond = <T>(produce: () => ViewResult<T>, partialParts?: string[], patchPartial?: (d: T) => T) => Promise<ViewResult<T>>;

export interface ForensicHelpers {
  respond: Respond;
  ready: <T>(data: T) => ViewResult<T>;
  denied: <T>() => ViewResult<T>;
}

function deepFreeze<T>(o: T): T {
  if (o && typeof o === 'object' && !Object.isFrozen(o)) {
    Object.freeze(o);
    for (const v of Object.values(o as Record<string, unknown>)) deepFreeze(v);
  }
  return o;
}
// Protected fixture state: views receive clones; simulated actions can never mutate these.
for (const f of [EVIDENCE, CUSTODY, GAPS, INCIDENTS, INCIDENT_PROJECTIONS, CASE_PROJECTIONS]) deepFreeze(f);

const capsOf = (slug: string) => SECTIONS.find((s) => s.slug === slug)?.projectionCapabilities ?? [];
export const A02_SECTION_CAPS = {
  vault: capsOf('evidence-vault'),
  provenance: capsOf('evidence-provenance'),
  custody: capsOf('chain-of-custody'),
  incidents: capsOf('incident-management'),
};

function hasProjection(actorId: string, caps: readonly string[]): boolean {
  return caps.some((c) => READ_OPS.some((o) => findGrant(actorId, c, o)));
}
const clone = <T,>(v: T): T => structuredClone(v);

const keyOf = (e: { id: string; version: number }) => `${e.id}@${e.version}`;
export function parseEvidenceKey(key: string): { id: string; version: number | null } {
  const m = /^([A-Z0-9-]{3,40})(?:@(\d{1,4}))?$/.exec(key);
  if (!m) return { id: '', version: null };
  return { id: m[1]!, version: m[2] ? Number(m[2]) : null };
}

/** Evidence released to an external verifier is the only vault scope a verifier sees (recipient grant). */
const VERIFIER_DISCLOSED = new Set(
  CUSTODY.flatMap((t) => t.events.filter((e) => e.transfer?.recipientType === 'EXTERNAL_VERIFIER' && (e.state === 'RECORDED' || e.state === 'AUTHORIZED')).map((e) => `${e.evidenceId}@${e.evidenceVersion}`)),
);

function visibleEvidence(scope: SimulatedScope): EvidenceVM[] {
  const inTenant = EVIDENCE.filter((e) => e.tenantId === scope.tenantId);
  if (scope.actorId === 'ACT-VERIFIER') return inTenant.filter((e) => VERIFIER_DISCLOSED.has(keyOf(e)));
  return inTenant;
}

function principalName(id: string): string {
  return PRINCIPALS.find((p) => p.id === id)?.displayName ?? id;
}

/** "Only assigned tenant cases" (DASH-05). Managers and auditors see all tenant cases (prototype interpretation OD-A02-05). */
function visibleIncidents(scope: SimulatedScope): IncidentVM[] {
  const inTenant = INCIDENTS.filter((i) => i.tenantId === scope.tenantId);
  if (findGrant(scope.actorId, 'CAP-15-01', 'manage') && scope.actorId === 'ACT-SOC-MANAGER') return inTenant;
  if (findGrant(scope.actorId, 'CAP-15-01', 'read') && scope.actorId === 'ACT-AUDITOR') return inTenant;
  const me = principalName(scope.principalId);
  return inTenant.filter((i) => i.owner === me || i.assignees.includes(me) || (scope.actorId === 'ACT-CUSTODIAN' && i.evidence.length > 0));
}

const integrityOf = (e: EvidenceVM) => composeDisposition(e.checks.filter((c) => c.dimension === 'INTEGRITY')).disposition;

function matchesEvidence(e: EvidenceVM, q: EvidenceQuery): boolean {
  if (q.evidenceType && e.evidenceType !== q.evidenceType) return false;
  if (q.kind && e.kind !== q.kind) return false;
  if (q.classification && e.classification !== q.classification) return false;
  if (q.source && !(e.source?.id === q.source || e.collector?.id === q.source)) return false;
  if (q.incident && !e.incidentIds.includes(q.incident)) return false;
  if (q.retention) {
    const r = parseToken(RETENTION_STATE, e.retention.state).value;
    if ((r ?? 'UNRECOGNISED') !== q.retention) return false;
  }
  if (q.integrity && integrityOf(e) !== q.integrity) return false;
  const text = q.text.trim().toLowerCase().slice(0, 200);
  if (!text) return true;
  return [e.id, keyOf(e), e.title, e.source?.id ?? '', e.collector?.id ?? '', ...e.assetIds, ...e.incidentIds, ...e.digests.map((d) => d.value ?? '')].some((v) => v.toLowerCase().includes(text));
}

/** Verifier: the disclosed slice of a projection (start + lineage + commitment + custody). */
function disclosedSlice(p: GraphProjectionVM, root: string): GraphProjectionVM {
  const keep = new Set([root]);
  let grew = true;
  while (grew) {
    grew = false;
    for (const e of p.edges) {
      const allowed = ['generated_by', 'performed_by', 'anchored_to', 'custody_successor', 'correlates_with'].includes(String(e.type));
      if (allowed && keep.has(e.source) && !keep.has(e.target)) {
        const t = p.nodes.find((n) => n.id === e.target);
        if (t && t.type !== 'SOURCE') { keep.add(e.target); grew = true; }
      }
      if (e.type === 'custody_successor' && keep.has(e.target) && !keep.has(e.source)) { keep.add(e.source); grew = true; }
    }
  }
  return {
    ...p, title: `${p.title} — disclosed verifier slice`, suppliedCompleteness: 'PARTIAL', startNodeId: root,
    truncation: { reason: 'Disclosed graph slice for the verifier recipient scope (DASH-03 permissions)', limit: 'recipient disclosure' },
    nodes: p.nodes.filter((n) => keep.has(n.id)), edges: p.edges.filter((e) => keep.has(e.source) && keep.has(e.target)), conflicts: [],
  };
}

const projectionCache = new Map<string, GraphProjectionVM>();
function allProjections(): GraphProjectionVM[] {
  for (const n of SCALE_SIZES) if (!projectionCache.has(`scale:${n}`)) projectionCache.set(`scale:${n}`, deepFreeze(scaleProjection(n)));
  return [...INCIDENT_PROJECTIONS, ...CASE_PROJECTIONS, ...SCALE_SIZES.map((n) => projectionCache.get(`scale:${n}`)!)];
}

function custodySummary(t: CustodyTimelineVM): CustodySummaryVM {
  return {
    evidenceId: t.evidenceId, evidenceVersion: t.evidenceVersion, evidenceTitle: t.evidenceTitle, eventCount: t.events.length,
    lastAt: t.events.map((e) => e.at).sort().at(-1) ?? '',
    actions: [...new Set(t.events.map((e) => String(e.action)))], actors: [...new Set(t.events.map((e) => e.actor.principalId))],
    recipientTypes: [...new Set(t.events.flatMap((e) => (e.transfer ? [e.transfer.recipientType] : [])))], states: [...new Set(t.events.map((e) => String(e.state)))],
  };
}

function inRange(at: string, from: string, to: string): boolean {
  const t = Date.parse(at);
  if (from && !Number.isNaN(Date.parse(from)) && t < Date.parse(from)) return false;
  if (to && !Number.isNaN(Date.parse(to)) && t > Date.parse(to) + 86_399_000) return false;
  return true;
}

export function createForensicMethods(h: ForensicHelpers): Pick<DataAdapter, 'listEvidence' | 'getEvidence' | 'listProjections' | 'getProjection' | 'listCustody' | 'getCustodyTimeline' | 'listIncidents' | 'getIncident'> {
  const { respond, ready, denied } = h;
  return {
    listEvidence(scope, q) {
      return respond<Page<EvidenceVM>>(
        () => {
          if (!hasProjection(scope.actorId, A02_SECTION_CAPS.vault)) return denied();
          const visible = visibleEvidence(scope);
          let rows = visible;
          if (q.version === 'latest') {
            const latest = new Map<string, EvidenceVM>();
            for (const e of rows) if (!latest.has(e.id) || latest.get(e.id)!.version < e.version) latest.set(e.id, e);
            rows = rows.filter((e) => latest.get(e.id) === e);
          }
          const filtered = rows.filter((e) => matchesEvidence(e, q));
          const size = Math.min(Math.max(1, q.pageSize), 100);
          const start = (Math.max(1, q.page) - 1) * size;
          return ready({ items: clone(filtered.slice(start, start + size)), total: filtered.length, scopeTotal: visible.length });
        },
        ['Custody continuity'],
        (p) => ({ ...p, items: p.items.map((e) => ({ ...e, checks: e.checks.map((c) => (c.dimension === 'CUSTODY' ? { ...c, outcome: null, basis: 'NOT_LOADED' as const } : c)) })) }),
      );
    },

    getEvidence(scope, key) {
      return respond(() => {
        if (!hasProjection(scope.actorId, A02_SECTION_CAPS.vault)) return denied();
        const { id, version } = parseEvidenceKey(key);
        const versions = visibleEvidence(scope).filter((e) => e.id === id);
        if (!versions.length) return denied(); // not found ≡ not visible
        const item = version === null ? versions.reduce((a, b) => (b.version > a.version ? b : a)) : versions.find((e) => e.version === version);
        if (!item) return denied();
        return ready({ item: clone(item), versions: versions.map((e) => e.version).sort((a, b) => a - b) });
      }, ['Verification history'], (d) => ({ ...d, item: { ...d.item, runs: [] } }));
    },

    listProjections(scope) {
      return respond<ProjectionSummaryVM[]>(() => {
        if (!hasProjection(scope.actorId, A02_SECTION_CAPS.provenance)) return denied();
        let list = allProjections().filter((p) => p.tenantId === scope.tenantId);
        if (scope.actorId === 'ACT-VERIFIER') list = list.filter((p) => p.id === 'incident:INC-SYN-0007');
        return ready(list.map((p) => ({ id: p.id, title: p.title, category: p.category, nodeCount: new Set(p.nodes.map((n) => n.id)).size, edgeCount: p.edges.length })));
      });
    },

    getProjection(scope, id) {
      return respond<GraphProjectionVM>(
        () => {
          if (!hasProjection(scope.actorId, A02_SECTION_CAPS.provenance)) return denied();
          const p = allProjections().find((x) => x.id === id && x.tenantId === scope.tenantId);
          if (!p) return denied();
          if (scope.actorId === 'ACT-VERIFIER') return p.id === 'incident:INC-SYN-0007' ? ready(clone(disclosedSlice(p, 'EV-SYN-000310@3'))) : denied();
          return ready(clone(p));
        },
        ['Edges beyond the first frontier'],
        (p) => ({ ...p, suppliedCompleteness: 'PARTIAL', truncation: { reason: 'Partial fixture scenario: only the start node’s first frontier loaded', limit: 'frontier 1' }, edges: p.edges.filter((e) => e.source === p.startNodeId || e.target === p.startNodeId) }),
      );
    },

    listCustody(scope, q) {
      return respond<CustodySummaryVM[]>(() => {
        if (!hasProjection(scope.actorId, A02_SECTION_CAPS.custody)) return denied();
        const vis = new Set(visibleEvidence(scope).map(keyOf));
        const text = q.text.trim().toLowerCase().slice(0, 200);
        const list = CUSTODY.filter((t) => vis.has(`${t.evidenceId}@${t.evidenceVersion}`)).filter((t) => {
          const evs = t.events.filter((e) =>
            (!q.action || e.action === q.action) &&
            (!q.actor || e.actor.principalId === q.actor || e.actor.actorProfile === q.actor) &&
            (!q.state || e.state === q.state) &&
            (!q.recipientType || e.transfer?.recipientType === q.recipientType) &&
            inRange(e.at, q.from, q.to));
          if (!evs.length) return false;
          if (!text) return true;
          return [t.evidenceId, `${t.evidenceId}@${t.evidenceVersion}`, t.evidenceTitle, ...t.events.map((e) => e.id)].some((v) => v.toLowerCase().includes(text));
        });
        return ready(list.map(custodySummary));
      });
    },

    getCustodyTimeline(scope, key) {
      return respond<CustodyTimelineVM>(
        () => {
          if (!hasProjection(scope.actorId, A02_SECTION_CAPS.custody)) return denied();
          const { id, version } = parseEvidenceKey(key);
          const vis = new Set(visibleEvidence(scope).map(keyOf));
          const t = CUSTODY.find((x) => x.evidenceId === id && (version === null || x.evidenceVersion === version) && vis.has(`${x.evidenceId}@${x.evidenceVersion}`));
          return t ? ready(clone(t)) : denied();
        },
        ['Later custody actions'],
        (t) => ({ ...t, complete: false, events: t.events.slice(0, 1) }),
      );
    },

    listIncidents(scope, q) {
      return respond<IncidentVM[]>(() => {
        if (!hasProjection(scope.actorId, A02_SECTION_CAPS.incidents)) return denied();
        const text = q.text.trim().toLowerCase().slice(0, 200);
        const list = visibleIncidents(scope).filter((i) => {
          if (q.state && (parseToken(INCIDENT_STATE, i.state).value ?? 'UNRECOGNISED') !== q.state) return false;
          if (q.severity && i.severity !== q.severity) return false;
          if (q.owner && i.owner !== q.owner) return false;
          if (q.rule && i.rule !== q.rule) return false;
          if (q.evidence === 'GAPS' && !i.gaps.length) return false;
          if (q.evidence === 'LINKED' && !i.evidence.length) return false;
          if (q.evidence === 'NONE' && i.evidence.length) return false;
          if (!inRange(i.updatedAt, q.from, q.to)) return false;
          if (!text) return true;
          return [i.id, i.title, i.owner, i.rule, ...i.alerts.map((a) => a.id), ...i.evidence.map((e) => e.id)].some((v) => v.toLowerCase().includes(text));
        });
        return ready(clone(list));
      });
    },

    getIncident(scope, id) {
      return respond<IncidentVM>(
        () => {
          if (!hasProjection(scope.actorId, A02_SECTION_CAPS.incidents)) return denied();
          const i = visibleIncidents(scope).find((x) => x.id === id);
          return i ? ready(clone(i)) : denied();
        },
        ['Evidence links', 'Missing-evidence observations'],
        (i) => ({ ...i, evidence: [], gaps: [] }),
      );
    },
  };
}
