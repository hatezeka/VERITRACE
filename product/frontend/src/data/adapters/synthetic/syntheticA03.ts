/**
 * Synthetic adapter methods for A03 (DASH-06 SOC, DASH-07 Threat Intelligence, DASH-08 AI,
 * DASH-09 Registry).
 *
 * Scope rules are a PRESENTATION-LAYER SIMULATION derived from the canonical role-capability matrix
 * (ROLE_CAPABILITY_MATRIX.csv 42fa308a…) and the DASH permission rows. They are not tenant isolation
 * or authorization. Hidden and missing records are indistinguishable (`denied`) and never
 * contribute to counts. Nothing here contacts a backend, Registry, BCBCTI, chain or model.
 */
import {
  AI_AVAILABILITY, ALL_AI_JOBS, CHECKSUM_EVIDENCE, CTI_OBJECTS, CTI_SHARING, MERKLE_BATCHES, ML_PUBLISHED_METRICS, REGISTRY_COMMITMENTS,
  SOC_ALERTS, SOC_EVENTS, SOC_GAPS, SOC_RULES, SOC_SOURCES, SOC_WINDOW, SOURCE_TENANT,
} from './a03Fixtures';
import { CUSTODY } from './forensicFixtures';
import { findGrant } from '../../../domain/permissions';
import { A03_CAPS, hasA03Projection } from '../../../domain/a03Capabilities';
import { parseToken } from '../../../domain/forensics';
import { ALERT_STATE } from '../../../domain/forensics';
import { CTI_STATE, SHARE_STATE, type AiKind } from '../../../domain/a03';
import type {
  AiAvailabilityVM, AiJobVM, AiQuery, ChecksumEvidenceVM, CtiObjectVM, CtiQuery, CtiSharingVM, MerkleBatchVM, MlPublishedMetricVM,
  RegistryCommitmentVM, RegistryQuery, SocObservationsVM, SocQuery, SocRecordVM,
} from '../../../domain/a03ViewModels';
import type { SimulatedScope, ViewResult } from '../../../domain/viewModels';
import type { ForensicHelpers } from './syntheticForensics';

function deepFreeze<T>(o: T): T {
  if (o && typeof o === 'object' && !Object.isFrozen(o)) {
    Object.freeze(o);
    for (const v of Object.values(o as Record<string, unknown>)) deepFreeze(v);
  }
  return o;
}
// Protected fixture state: views receive clones; simulated actions can never mutate these.
for (const f of [SOC_RULES, SOC_SOURCES, SOC_EVENTS, SOC_ALERTS, CTI_OBJECTS, CTI_SHARING, ALL_AI_JOBS, AI_AVAILABILITY, ML_PUBLISHED_METRICS, REGISTRY_COMMITMENTS, MERKLE_BATCHES, CHECKSUM_EVIDENCE]) deepFreeze(f);

const clone = <T,>(v: T): T => structuredClone(v);

export { A03_CAPS, hasA03Projection };

// ---------------------------------------------------------------------------------------------
// SOC
// ---------------------------------------------------------------------------------------------
const OPEN_GAP_STATES = new Set(['PENDING', 'CONFIRMED_OBSERVABLE', 'UNKNOWN', 'REOPENED']);
const inRange = (t: string | null, from: string, to: string) => {
  if (!t) return !from && !to;
  const d = t.slice(0, 10);
  return (!from || d >= from) && (!to || d <= to);
};

function healthNow(sourceId: string): string {
  const s = SOC_SOURCES.find((x) => x.sourceId === sourceId);
  return (s?.timeline[s.timeline.length - 1]?.state as string) ?? 'UNKNOWN';
}

/** Coverage precedence: SOURCE_UNAVAILABLE > PARSER_LAG > COMPLETE (QUERY_ERROR is the `error` view state). */
export function coverageFor(sourceIds: readonly string[]): { coverage: string; note: string } {
  const states = sourceIds.map((s) => ({ s, h: healthNow(s), any: SOC_SOURCES.find((x) => x.sourceId === s)?.timeline.map((t) => t.state as string) ?? ['UNKNOWN'] }));
  const unavailable = states.filter((x) => x.any.includes('UNKNOWN') || x.any.includes('NOT_REPORTING'));
  if (unavailable.length) return { coverage: 'SOURCE_UNAVAILABLE', note: `Health unavailable or not reporting during the window for ${unavailable.map((x) => x.s).join(', ')}. A no-match is not a true negative.` };
  const lag = states.filter((x) => x.h === 'LATE');
  if (lag.length) return { coverage: 'PARSER_LAG', note: `Parser lag on ${lag.map((x) => x.s).join(', ')}: raw records are not yet normalized. A no-match is not a true negative.` };
  return { coverage: 'COMPLETE', note: 'Every source in scope reported for the whole window (fixture-declared). A no-match here is a true no-match within this window and scope only.' };
}

function streamHasOpenGap(stream: string): boolean {
  return SOC_GAPS.some((g) => g.scope.stream === stream && OPEN_GAP_STATES.has(g.state as string));
}

/** Verifier sees only evidence versions released to an external verifier (same rule as A02). */
const VERIFIER_DISCLOSED = new Set(
  CUSTODY.flatMap((t) => t.events.filter((e) => e.transfer?.recipientType === 'EXTERNAL_VERIFIER' && (e.state === 'RECORDED' || e.state === 'AUTHORIZED')).map((e) => `${e.evidenceId}@${e.evidenceVersion}`)),
);

// ---------------------------------------------------------------------------------------------
// AI visibility: "leave unpublished drafts private" (DASH-08). Drafts are visible to the requester
// and to actors with a review/approve grant on CAP-20-02 only.
// ---------------------------------------------------------------------------------------------
function canSeeJob(scope: SimulatedScope, j: AiJobVM): boolean {
  if (j.tenantId !== scope.tenantId) return false;
  if (!hasA03Projection(scope.actorId, A03_CAPS[j.kind])) return false;
  if (j.review.state === 'DRAFT_UNPUBLISHED') {
    return j.requestedBy === scope.principalId || Boolean(findGrant(scope.actorId, 'CAP-20-02', 'approve') ?? findGrant(scope.actorId, 'CAP-20-02', 'review'));
  }
  return true;
}

export interface A03Methods {
  getSocObservations(scope: SimulatedScope, query: SocQuery): Promise<ViewResult<SocObservationsVM>>;
  getSocRecord(scope: SimulatedScope, id: string): Promise<ViewResult<SocRecordVM>>;
  listCti(scope: SimulatedScope, query: CtiQuery): Promise<ViewResult<CtiObjectVM[]>>;
  getCti(scope: SimulatedScope, key: string): Promise<ViewResult<{ item: CtiObjectVM; versions: number[] }>>;
  getCtiSharing(scope: SimulatedScope): Promise<ViewResult<CtiSharingVM>>;
  getAiAvailability(scope: SimulatedScope): Promise<ViewResult<{ items: AiAvailabilityVM[]; mlMetrics: MlPublishedMetricVM[] }>>;
  listAiJobs(scope: SimulatedScope, kind: AiKind, query: AiQuery): Promise<ViewResult<AiJobVM[]>>;
  getAiJob(scope: SimulatedScope, id: string): Promise<ViewResult<AiJobVM>>;
  listRegistryCommitments(scope: SimulatedScope, query: RegistryQuery): Promise<ViewResult<RegistryCommitmentVM[]>>;
  getRegistryCommitment(scope: SimulatedScope, id: string): Promise<ViewResult<RegistryCommitmentVM>>;
  listMerkleBatches(scope: SimulatedScope): Promise<ViewResult<MerkleBatchVM[]>>;
  getMerkleBatch(scope: SimulatedScope, id: string): Promise<ViewResult<MerkleBatchVM>>;
  getChecksumEvidence(scope: SimulatedScope): Promise<ViewResult<ChecksumEvidenceVM>>;
}

export function parseCtiKey(key: string): { id: string; version: number | null } {
  const m = /^([A-Z0-9-]{3,40})(?:@(\d{1,4}))?$/.exec(key);
  if (!m) return { id: '', version: null };
  return { id: m[1]!, version: m[2] ? Number(m[2]) : null };
}

export function createA03Methods({ respond, ready, denied }: ForensicHelpers): A03Methods {
  function visibleRegistry(scope: SimulatedScope): RegistryCommitmentVM[] | null {
    if (!hasA03Projection(scope.actorId, A03_CAPS.registry)) return null;
    // Platform administrators observe write coordination across tenants (CAP-12-03 observe) without payload representations.
    if (findGrant(scope.actorId, 'CAP-12-03', 'observe') && !findGrant(scope.actorId, 'CAP-12-01', 'read')) {
      return REGISTRY_COMMITMENTS.map((r) => {
        const c = clone(r) as RegistryCommitmentVM;
        c.representations = c.representations.map((p) => ({ ...p, value: null, basis: 'NOT_AVAILABLE', note: 'Not in this simulated role’s projection (CAP-12-03 observe: coordination and recovery only).' }));
        return c;
      });
    }
    const inTenant = REGISTRY_COMMITMENTS.filter((r) => r.tenantId === scope.tenantId);
    if (scope.actorId === 'ACT-VERIFIER') return inTenant.filter((r) => VERIFIER_DISCLOSED.has(`${r.subject.id}@${r.subject.version}`));
    return inTenant as RegistryCommitmentVM[];
  }

  return {
    getSocObservations(scope, q) {
      return respond<SocObservationsVM>(
        () => {
          const ev = hasA03Projection(scope.actorId, A03_CAPS.socEvents);
          const al = hasA03Projection(scope.actorId, A03_CAPS.socAlerts);
          const gp = hasA03Projection(scope.actorId, A03_CAPS.socGaps);
          if (!ev && !al && !gp) return denied();
          const sources = SOC_SOURCES.filter((s) => SOURCE_TENANT[s.sourceId] === scope.tenantId);
          const events = ev ? SOC_EVENTS.filter((e) => e.tenantId === scope.tenantId) : [];
          const alerts = al ? SOC_ALERTS.filter((a) => a.tenantId === scope.tenantId) : [];
          const gaps = gp ? SOC_GAPS.filter((g) => g.scope.tenantId === scope.tenantId) : [];
          const text = q.text.trim().toLowerCase().slice(0, 200);
          const fEvents = events.filter((e) => {
            if (q.asset && e.assetId !== q.asset) return false;
            if (q.rule && !e.ruleResults.some((r) => r.ruleId === q.rule)) return false;
            if (q.stream && e.stream !== q.stream) return false;
            if (!inRange(e.receiptTime, q.from, q.to)) return false;
            if (q.gap === 'WITH_OPEN_GAP' && !streamHasOpenGap(e.stream)) return false;
            if (q.gap === 'NO_OPEN_GAP' && streamHasOpenGap(e.stream)) return false;
            if (q.ingestion && healthNow(e.sourceId) !== q.ingestion) return false;
            if (q.status && !e.alertIds.some((id) => alerts.find((a) => a.id === id && parseToken(ALERT_STATE, a.state).value === q.status))) return false;
            if (text && !(e.id.toLowerCase().includes(text) || e.raw.toLowerCase().includes(text) || (e.actor ?? '').toLowerCase().includes(text))) return false;
            return true;
          });
          const fAlerts = alerts.filter((a) => {
            if (q.asset && !a.assetIds.includes(q.asset)) return false;
            if (q.rule && a.ruleId !== q.rule) return false;
            if (q.status && (parseToken(ALERT_STATE, a.state).value ?? 'UNRECOGNISED') !== q.status) return false;
            if (q.stream && !a.inputEvents.some((ie) => SOC_EVENTS.find((e) => e.id === ie.id)?.stream === q.stream)) return false;
            if (q.gap === 'WITH_OPEN_GAP' && a.gapIds.length === 0) return false;
            if (q.gap === 'NO_OPEN_GAP' && a.gapIds.length > 0) return false;
            if (!inRange(a.window.to, q.from, q.to)) return false;
            if (text && !(a.id.toLowerCase().includes(text) || a.ruleId.toLowerCase().includes(text))) return false;
            return true;
          });
          const fGaps = gaps.filter((g) => {
            if (q.stream && g.scope.stream !== q.stream) return false;
            if (q.gap === 'WITH_OPEN_GAP' && !OPEN_GAP_STATES.has(g.state as string)) return false;
            if (q.gap === 'NO_OPEN_GAP' && OPEN_GAP_STATES.has(g.state as string)) return false;
            if (!inRange(g.tSeen, q.from, q.to)) return false;
            if (text && !g.id.toLowerCase().includes(text)) return false;
            return true;
          });
          const scopeSources = (q.stream ? sources.filter((s) => s.stream === q.stream) : q.asset ? sources.filter((s) => s.assetId === q.asset) : sources).map((s) => s.sourceId);
          const cov = coverageFor(scopeSources);
          return ready<SocObservationsVM>({
            window: { ...SOC_WINDOW }, coverage: cov.coverage, coverageNote: cov.note,
            events: clone(fEvents), alerts: clone(fAlerts), gaps: clone(fGaps), sources: gp || ev ? clone(sources) : [], rules: clone(SOC_RULES),
            scopeTotals: { events: events.length, alerts: alerts.length, gaps: gaps.length },
          });
        },
        ['Source health timeline', 'Gap observations'],
        (d) => ({ ...d, sources: [], gaps: [] }),
      );
    },

    getSocRecord(scope, id) {
      return respond<SocRecordVM>(() => {
        if (id.startsWith('EVT-') && hasA03Projection(scope.actorId, A03_CAPS.socEvents)) {
          const e = SOC_EVENTS.find((x) => x.id === id && x.tenantId === scope.tenantId);
          if (e) return ready<SocRecordVM>({ kind: 'event', event: clone(e), rules: clone(SOC_RULES.filter((r) => e.ruleResults.some((rr) => rr.ruleId === r.id))) });
        }
        if (id.startsWith('ALR-') && hasA03Projection(scope.actorId, A03_CAPS.socAlerts)) {
          const a = SOC_ALERTS.find((x) => x.id === id && x.tenantId === scope.tenantId);
          if (a) {
            const events = hasA03Projection(scope.actorId, A03_CAPS.socEvents) ? SOC_EVENTS.filter((e) => a.inputEvents.some((ie) => ie.id === e.id) && e.tenantId === scope.tenantId) : [];
            return ready<SocRecordVM>({ kind: 'alert', alert: clone(a), rule: clone(SOC_RULES.find((r) => r.id === a.ruleId) ?? null), events: clone(events) });
          }
        }
        if (id.startsWith('GAP-') && hasA03Projection(scope.actorId, A03_CAPS.socGaps)) {
          const g = SOC_GAPS.find((x) => x.id === id && x.scope.tenantId === scope.tenantId);
          if (g) return ready<SocRecordVM>({ kind: 'gap', gap: clone(g), health: clone(SOC_SOURCES.find((s) => s.sourceId === g.scope.source) ?? null) });
        }
        // Missing, foreign, malformed and unauthorized are indistinguishable.
        return denied();
      });
    },

    listCti(scope, q) {
      return respond<CtiObjectVM[]>(
        () => {
          if (!hasA03Projection(scope.actorId, A03_CAPS.cti)) return denied();
          const visible = CTI_OBJECTS.filter((c) => c.tenantId === scope.tenantId);
          const latest = new Map<string, CtiObjectVM>();
          for (const c of visible) if (!latest.has(c.id) || latest.get(c.id)!.version < c.version) latest.set(c.id, c);
          const shared = new Map(CTI_SHARING.items.map((i) => [`${i.ctiId}@${i.version}`, i.state as string]));
          const text = q.text.trim().toLowerCase().slice(0, 200);
          const now = Date.parse(SOC_WINDOW.to);
          const list = [...latest.values()].filter((c) => {
            if (q.collection && c.collection !== q.collection) return false;
            if (q.type && c.observableType !== q.type) return false;
            if (q.state && (parseToken(CTI_STATE, c.state).value ?? 'UNRECOGNISED') !== q.state) return false;
            if (q.quality && !c.quality.some((f) => f.state === q.quality)) return false;
            if (q.freshness === 'FRESH' && !(c.validUntil && Date.parse(c.validUntil) > now)) return false;
            if (q.freshness === 'EXPIRED' && !(c.validUntil && Date.parse(c.validUntil) <= now)) return false;
            if (q.freshness === 'UNKNOWN' && c.validUntil) return false;
            if (q.incident && !c.incidents.includes(q.incident)) return false;
            if (q.sharing === 'NONE' && shared.has(`${c.id}@${c.version}`)) return false;
            if (q.sharing && q.sharing !== 'NONE' && (parseToken(SHARE_STATE, shared.get(`${c.id}@${c.version}`)).value ?? '') !== q.sharing) return false;
            if (text && !(`${c.id}@${c.version}`.toLowerCase().includes(text) || c.normalizedValue.toLowerCase().includes(text) || c.stixId.includes(text))) return false;
            return true;
          });
          return ready(clone(list));
        },
        ['Quality factors'],
        (l) => l.map((c) => ({ ...c, quality: [] })),
      );
    },

    getCti(scope, key) {
      return respond<{ item: CtiObjectVM; versions: number[] }>(() => {
        if (!hasA03Projection(scope.actorId, A03_CAPS.cti)) return denied();
        const { id, version } = parseCtiKey(key);
        const all = CTI_OBJECTS.filter((c) => c.id === id && c.tenantId === scope.tenantId);
        if (!all.length) return denied();
        const item = version === null ? all.reduce((a, b) => (b.version > a.version ? b : a)) : all.find((c) => c.version === version);
        return item ? ready({ item: clone(item), versions: all.map((c) => c.version).sort((a, b) => a - b) }) : denied();
      });
    },

    getCtiSharing(scope) {
      return respond<CtiSharingVM>(() => {
        if (!hasA03Projection(scope.actorId, A03_CAPS.ctiSharing)) return denied();
        const visibleIds = new Set(CTI_OBJECTS.filter((c) => c.tenantId === scope.tenantId).map((c) => `${c.id}@${c.version}`));
        const data = clone(CTI_SHARING) as CtiSharingVM;
        data.items = data.items.filter((i) => visibleIds.has(`${i.ctiId}@${i.version}`));
        return ready(data);
      });
    },

    getAiAvailability(scope) {
      return respond(() => {
        if (!hasA03Projection(scope.actorId, A03_CAPS.ai)) return denied();
        const items = AI_AVAILABILITY.filter((a) => hasA03Projection(scope.actorId, A03_CAPS[a.kind]));
        return ready({ items: clone(items) as AiAvailabilityVM[], mlMetrics: hasA03Projection(scope.actorId, A03_CAPS.ml) ? clone(ML_PUBLISHED_METRICS) as MlPublishedMetricVM[] : [] });
      });
    },

    listAiJobs(scope, kind, q) {
      return respond<AiJobVM[]>(() => {
        if (!hasA03Projection(scope.actorId, A03_CAPS[kind])) return denied();
        const text = q.text.trim().toLowerCase().slice(0, 200);
        const list = ALL_AI_JOBS.filter((j) => j.kind === kind && canSeeJob(scope, j)).filter((j) => {
          if (q.model && !j.modelOrRecipe.toLowerCase().includes(q.model.toLowerCase())) return false;
          if (q.caseId && j.caseId !== q.caseId) return false;
          if (q.status && j.state !== q.status) return false;
          if (q.reason && j.reason !== q.reason) return false;
          if (!inRange(j.requestedAt, q.from, q.to)) return false;
          if (text && !(j.id.toLowerCase().includes(text) || j.purpose.toLowerCase().includes(text))) return false;
          return true;
        });
        return ready(clone(list) as AiJobVM[]);
      });
    },

    getAiJob(scope, id) {
      return respond<AiJobVM>(() => {
        const j = ALL_AI_JOBS.find((x) => x.id === id);
        return j && canSeeJob(scope, j) ? ready(clone(j) as AiJobVM) : denied();
      });
    },

    listRegistryCommitments(scope, q) {
      return respond<RegistryCommitmentVM[]>(
        () => {
          const visible = visibleRegistry(scope);
          if (!visible) return denied();
          const list = visible.filter((r) => {
            if (q.operation && r.operation !== q.operation) return false;
            if (q.tenant && r.tenantId !== q.tenant) return false;
            if (q.state && r.state !== q.state) return false;
            if (q.profile && r.profile !== q.profile) return false;
            if (q.version && !r.tarVersions.some((t) => String(t.version) === q.version)) return false;
            if (q.chain && r.chain !== q.chain) return false;
            if (!inRange(r.updatedAt, q.from, q.to)) return false;
            return true;
          });
          return ready(clone(list));
        },
        ['Reconciliation history'],
        (l) => l.map((r) => ({ ...r, reconciliation: null })),
      );
    },

    getRegistryCommitment(scope, id) {
      return respond<RegistryCommitmentVM>(() => {
        const r = visibleRegistry(scope)?.find((x) => x.id === id);
        return r ? ready(clone(r)) : denied();
      });
    },

    listMerkleBatches(scope) {
      return respond<MerkleBatchVM[]>(() => {
        if (!hasA03Projection(scope.actorId, A03_CAPS.registry) || scope.actorId === 'ACT-VERIFIER') return denied();
        return ready(clone(MERKLE_BATCHES.filter((b) => b.tenantId === scope.tenantId)) as MerkleBatchVM[]);
      });
    },

    getMerkleBatch(scope, id) {
      return respond<MerkleBatchVM>(() => {
        if (!hasA03Projection(scope.actorId, A03_CAPS.registry) || scope.actorId === 'ACT-VERIFIER') return denied();
        const b = MERKLE_BATCHES.find((x) => x.id === id && x.tenantId === scope.tenantId);
        return b ? ready(clone(b) as MerkleBatchVM) : denied();
      });
    },

    getChecksumEvidence(scope) {
      return respond<ChecksumEvidenceVM>(() => (hasA03Projection(scope.actorId, A03_CAPS.registry) ? ready(clone(CHECKSUM_EVIDENCE) as ChecksumEvidenceVM) : denied()));
    },
  };
}
