/**
 * Synthetic adapter methods for A04 (DASH-10 Independent Verification, DASH-11 Reports, DASH-12
 * Audit, DASH-16 System Health). Loaded on first use, like A03.
 *
 * Scope rules are a PRESENTATION-LAYER SIMULATION derived from the canonical role-capability matrix
 * (ROLE_CAPABILITY_MATRIX.csv). Hidden, foreign, missing and malformed identifiers all return the same
 * `denied` result, so no existence is leaked and nothing hidden contributes to counts. Nothing here
 * contacts a Registry, chain, BCBCTI, model, database or service; no record is ever mutated.
 */
import verificationFixtures from './a04/verificationFixtures.json';
import auditFixtures from './a04/auditFixtures.json';
import { A04_NOW, RECOVERY, REPORTS, SERVICES } from './a04Fixtures';
import { findGrant, READ_OPS } from '../../../domain/permissions';
import { A04_CAPS } from '../../../domain/a04';
import type { AuditCheckpoint, AuditEntryRecord, AuditSegment } from '../../../domain/a04/auditChain';
import type { TrustConfiguration, VerificationPolicy } from '../../../domain/a04/verifier';
import type {
  AuditPageVM, AuditQuery, AuditSegmentVM, ReportQuery, ReportVM, SystemHealthVM, VerificationCatalogVM, VerificationPackageMetaVM, VerificationPackageVM,
} from '../../../domain/a04ViewModels';
import type { Page, SimulatedScope, ViewResult } from '../../../domain/viewModels';
import type { ForensicHelpers } from './syntheticForensics';

function deepFreeze<T>(o: T): T {
  if (o && typeof o === 'object' && !Object.isFrozen(o)) {
    Object.freeze(o);
    for (const v of Object.values(o as Record<string, unknown>)) deepFreeze(v);
  }
  return o;
}
for (const f of [verificationFixtures, auditFixtures, REPORTS, SERVICES, RECOVERY]) deepFreeze(f);
const clone = <T,>(v: T): T => structuredClone(v);

const has = (actorId: string, caps: readonly string[]) => caps.some((c) => READ_OPS.some((o) => findGrant(actorId, c, o)));

/** Packages disclosed to the recipient scope: all synthetic packages concern EV-SYN-000310@3, released to the external verifier. */
const PACKAGE_META: VerificationPackageMetaVM[] = verificationFixtures.packages.map((p) => {
  const parsed = JSON.parse(p.text) as { tenant?: unknown; evidence?: { ref?: unknown; version?: unknown } };
  return {
    id: p.id, scenario: p.scenario, title: p.title, fileSha256: p.fileSha256, sizeBytes: new TextEncoder().encode(p.text).length,
    defaultPolicy: p.defaultPolicy, defaultTrustConfig: p.defaultTrustConfig,
    tenant: typeof parsed.tenant === 'string' ? parsed.tenant : 'unknown',
    evidenceRef: `${String(parsed.evidence?.ref ?? '?')}@${String(parsed.evidence?.version ?? '?')}`,
  };
});

// ---------------------------------------------------------------- reports visibility (DASH-11)
const PARTICIPANT_OPS = ['prepare', 'review', 'approve', 'release'] as const;
function canSeeReport(scope: SimulatedScope, r: ReportVM): boolean {
  if (r.tenantId !== scope.tenantId) return false;
  const participant = PARTICIPANT_OPS.some((o) => findGrant(scope.actorId, r.capability, o));
  const reader = participant || Boolean(findGrant(scope.actorId, r.capability, 'read'));
  if (!reader) return false;
  // "Leave unpublished drafts private": DRAFT and REVIEWED are visible only to participants.
  if ((r.state === 'DRAFT' || r.state === 'REVIEWED') && !participant) return false;
  return true;
}
export function reportKey(r: Pick<ReportVM, 'id' | 'version'>) {
  return `${r.id}@${r.version}`;
}
export function parseReportKey(key: string): { id: string; version: number | null } {
  const m = /^(RPT-SYN-\d{4})(?:@(\d{1,3}))?$/.exec(key);
  return m ? { id: m[1]!, version: m[2] ? Number(m[2]) : null } : { id: '', version: null };
}

// ---------------------------------------------------------------- audit projection (DASH-12)
const ENTRIES = auditFixtures.entries as AuditEntryRecord[];
const SEGMENTS = auditFixtures.segments as AuditSegment[];
const CHECKPOINTS = auditFixtures.checkpoints as AuditCheckpoint[];
type AuditProjection = AuditPageVM['projection'];

function auditProjection(actorId: string): AuditProjection | null {
  if (findGrant(actorId, 'CAP-23-01', 'read')) return 'FULL';
  if (findGrant(actorId, 'CAP-23-01', 'observe')) return 'METADATA_ONLY';
  if (has(actorId, ['CAP-11-01'])) return 'CUSTODY_ONLY';
  return null;
}
const PROJECTION_NOTE: Record<AuditProjection, string> = {
  FULL: 'Full audit projection for this tenant (CAP-23-01 read).',
  METADATA_ONLY: 'Operational metadata only (CAP-23-01 observe): actor, target, purpose and detail are outside this projection; integrity references remain visible.',
  CUSTODY_ONLY: 'Custody actions only (CAP-11-01). Other audit records are outside this projection and are not counted.',
};
const VERIFIER_TARGETS = new Set(['EV-SYN-000310@3', 'PKG-SYN-0001', 'PKG-SYN-0002']);
const REDACT_KEYS = ['actorPrincipal', 'target', 'purpose', 'policy', 'beforeRef', 'afterRef', 'detail', 'correlationId'] as const;

function projectEntry(e: AuditEntryRecord, p: AuditProjection, actorId: string): AuditEntryRecord | null {
  const custody = (e.action ?? '').startsWith('custody.') || (e.action ?? '').startsWith('verification.');
  if (p === 'CUSTODY_ONLY') {
    if (!custody) return null;
    if (actorId === 'ACT-VERIFIER' && !VERIFIER_TARGETS.has(e.target ?? '')) return null;
  }
  const c = clone(e);
  if (p === 'METADATA_ONLY' && !c.integrity.redacted) {
    for (const k of REDACT_KEYS) (c as unknown as Record<string, unknown>)[k] = null;
    c.integrity = { ...c.integrity, redacted: true };
  }
  return c;
}
function visibleEntries(scope: SimulatedScope): { p: AuditProjection; entries: AuditEntryRecord[] } | null {
  const p = auditProjection(scope.actorId);
  if (!p) return null;
  const entries = ENTRIES.filter((e) => e.tenant === scope.tenantId).map((e) => projectEntry(e, p, scope.actorId)).filter((e): e is AuditEntryRecord => e !== null);
  return { p, entries };
}

const DATE = /^\d{4}-\d{2}-\d{2}$/;
const inDay = (t: string, from: string, to: string) => (!from || t.slice(0, 10) >= from) && (!to || t.slice(0, 10) <= to);

export interface A04Methods {
  getVerificationCatalog(scope: SimulatedScope): Promise<ViewResult<VerificationCatalogVM>>;
  getVerificationPackage(scope: SimulatedScope, id: string): Promise<ViewResult<VerificationPackageVM>>;
  listReports(scope: SimulatedScope, query: ReportQuery): Promise<ViewResult<Page<ReportVM>>>;
  getReport(scope: SimulatedScope, key: string): Promise<ViewResult<{ item: ReportVM; versions: number[] }>>;
  listAuditEntries(scope: SimulatedScope, query: AuditQuery): Promise<ViewResult<AuditPageVM>>;
  getAuditEntry(scope: SimulatedScope, id: string): Promise<ViewResult<{ entry: AuditEntryRecord; projection: AuditProjection }>>;
  getAuditSegment(scope: SimulatedScope, id: string): Promise<ViewResult<AuditSegmentVM>>;
  getSystemHealth(scope: SimulatedScope): Promise<ViewResult<SystemHealthVM>>;
}

export function createA04Methods({ respond, ready, denied }: ForensicHelpers): A04Methods {
  const visiblePackages = (scope: SimulatedScope) => PACKAGE_META.filter((p) => p.tenant === scope.tenantId);
  return {
    getVerificationCatalog(scope) {
      return respond<VerificationCatalogVM>(() => {
        if (!has(scope.actorId, A04_CAPS.verification)) return denied();
        return ready({
          packages: clone(visiblePackages(scope)),
          policies: clone(verificationFixtures.policies) as unknown as VerificationPolicy[],
          trustConfigurations: clone(verificationFixtures.trustConfigurations) as unknown as TrustConfiguration[],
          productionTrust: clone(verificationFixtures.productionTrustConfiguration) as VerificationCatalogVM['productionTrust'],
          packageFormat: verificationFixtures.packageFormat,
        });
      }, ['Synthetic package catalogue'], (d) => ({ ...d, packages: [] }));
    },
    getVerificationPackage(scope, id) {
      return respond<VerificationPackageVM>(() => {
        if (!has(scope.actorId, A04_CAPS.verification)) return denied();
        const meta = visiblePackages(scope).find((p) => p.id === id);
        const fx = verificationFixtures.packages.find((p) => p.id === id);
        if (!meta || !fx) return denied();
        return ready({ meta: clone(meta), text: fx.text });
      });
    },
    listReports(scope, q) {
      return respond<Page<ReportVM>>(() => {
        if (!has(scope.actorId, A04_CAPS.reports)) return denied();
        const visible = REPORTS.filter((r) => canSeeReport(scope, r));
        // Latest visible version per report id in the list (older versions via detail history).
        const latest = new Map<string, ReportVM>();
        for (const r of visible) if ((latest.get(r.id)?.version ?? 0) < r.version) latest.set(r.id, r);
        const all = [...latest.values()];
        const text = q.text.trim().toLowerCase().slice(0, 200);
        const items = all
          .filter((r) => !text || `${r.id} ${r.title} ${r.summary} ${r.sources.map((s) => s.id).join(' ')}`.toLowerCase().includes(text))
          .filter((r) => !q.category || r.category === q.category)
          .filter((r) => !q.state || r.state === q.state)
          .filter((r) => inDay(r.updatedAt, DATE.test(q.from) ? q.from : '', DATE.test(q.to) ? q.to : ''))
          .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt) || a.id.localeCompare(b.id));
        const size = Math.min(Math.max(q.pageSize || 10, 1), 50);
        const pages = Math.max(1, Math.ceil(items.length / size));
        const page = Math.min(Math.max(q.page || 1, 1), pages);
        return ready({ items: clone(items.slice((page - 1) * size, page * size)), total: items.length, scopeTotal: all.length });
      });
    },
    getReport(scope, key) {
      return respond<{ item: ReportVM; versions: number[] }>(() => {
        if (!has(scope.actorId, A04_CAPS.reports)) return denied();
        const { id, version } = parseReportKey(key);
        if (!id) return denied();
        const versions = REPORTS.filter((r) => r.id === id && canSeeReport(scope, r)).map((r) => r.version).sort((a, b) => a - b);
        if (!versions.length) return denied();
        const v = version ?? versions.at(-1)!;
        const item = REPORTS.find((r) => r.id === id && r.version === v);
        if (!item || !canSeeReport(scope, item)) return denied();
        return ready({ item: clone(item), versions });
      });
    },
    listAuditEntries(scope, q) {
      return respond<AuditPageVM>(() => {
        const vis = visibleEntries(scope);
        if (!vis) return denied();
        const text = q.text.trim().toLowerCase().slice(0, 200);
        const items = vis.entries
          .filter((e) => !text || [e.auditId, e.action, e.target, e.actorPrincipal, e.correlationId, e.detail].some((v) => (v ?? '').toLowerCase().includes(text)))
          .filter((e) => !q.outcome || e.outcomeKind === q.outcome)
          .filter((e) => !q.segment || e.segment === q.segment)
          .filter((e) => !q.actor || e.actorRole === q.actor)
          .filter((e) => !q.action || (e.action ?? '').startsWith(q.action))
          .filter((e) => inDay(e.time, DATE.test(q.from) ? q.from : '', DATE.test(q.to) ? q.to : ''))
          .sort((a, b) => b.time.localeCompare(a.time) || a.auditId.localeCompare(b.auditId));
        const size = Math.min(Math.max(q.pageSize || 15, 1), 50);
        const pages = Math.max(1, Math.ceil(items.length / size));
        const page = Math.min(Math.max(q.page || 1, 1), pages);
        const segIds = new Set(vis.entries.map((e) => e.segment));
        // Unavailable segments are listed when the role can see the tenant's audit stream at all.
        const segments = SEGMENTS.filter((s) => s.tenant === scope.tenantId && (segIds.has(s.segmentId) || (s.availability === 'UNAVAILABLE' && vis.p !== 'CUSTODY_ONLY')));
        return ready({ items: clone(items.slice((page - 1) * size, page * size)), total: items.length, scopeTotal: vis.entries.length, segments: clone(segments), projection: vis.p, projectionNote: PROJECTION_NOTE[vis.p] });
      }, ['Audit segment index'], (d) => ({ ...d, segments: [] }));
    },
    getAuditEntry(scope, id) {
      return respond<{ entry: AuditEntryRecord; projection: AuditProjection }>(() => {
        const vis = visibleEntries(scope);
        if (!vis) return denied();
        const e = vis.entries.find((x) => x.auditId === id);
        return e ? ready({ entry: e, projection: vis.p }) : denied();
      });
    },
    getAuditSegment(scope, id) {
      return respond<AuditSegmentVM>(() => {
        const vis = visibleEntries(scope);
        if (!vis || vis.p === 'CUSTODY_ONLY') return denied(); // a filtered custody view is not a segment
        const seg = SEGMENTS.find((s) => s.segmentId === id && s.tenant === scope.tenantId);
        if (!seg) return denied();
        return ready({ segment: clone(seg), entries: vis.entries.filter((e) => e.segment === id), checkpoint: clone(CHECKPOINTS.find((c) => c.segmentId === id) ?? null), projection: vis.p });
      });
    },
    getSystemHealth(scope) {
      return respond<SystemHealthVM>(() => {
        if (!has(scope.actorId, A04_CAPS.health)) return denied();
        const full = has(scope.actorId, ['CAP-24-01', 'CAP-24-02', 'CAP-24-03']);
        return ready({
          observedAt: A04_NOW,
          services: full ? clone(SERVICES) : clone(SERVICES.filter((s) => s.id === 'SVC-SYN-RECOVERY')),
          recovery: clone(RECOVERY),
          projection: full ? 'FULL' : 'RECOVERY_ONLY',
          notes: [
            'All health values are fixture-declared synthetic observations; no component is probed or contacted.',
            'Component health is distinct from proof outcomes and from authorization (CAP-24-02).',
            'Operational actions are simulated only. Restart, container, database, Registry, chain, credential and remediation actions do not exist in this prototype.',
          ],
        });
      }, ['Recovery and continuity panel'], (d) => ({ ...d, recovery: [] }));
    },
  };
}
