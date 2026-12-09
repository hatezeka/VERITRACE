/**
 * Synthetic adapter (A01). Serves deterministic fixtures through the DataAdapter boundary.
 *
 * Scope filtering here is a PRESENTATION-LAYER SIMULATION of tenant and role projection. It is
 * not tenant isolation, authentication or authorization; those remain backend responsibilities
 * (M01/M02/M03 and the data plane).
 */
import { ASSETS, COMMAND_OVERVIEW, FIXTURE_NOW, FIXTURE_SET, ORGANIZATIONS, PRINCIPALS } from './fixtures';
import type { DataAdapter, FixtureScenario, SimulatedActionRequest } from '../types';
import type {
  AssetQuery, AssetVM, CommandOverviewVM, OrganizationVM, Page, PrincipalQuery, PrincipalVM,
  Provenance, SimulatedActionResult, ViewResult,
} from '../../../domain/viewModels';
import { findGrant, projectAction, READ_OPS } from '../../../domain/permissions';
import { createForensicMethods } from './syntheticForensics';
import type { A03Methods } from './syntheticA03';
import type { A04Methods } from './syntheticA04';
import { parseLifecycle, parseOutcome } from '../../../domain/status';
import { SECTIONS } from '../../../app/sections';

/**
 * A03 methods are loaded on first use (dynamic import), so A03 fixtures stay out of the initial
 * bundle. The record type forces every A03Methods member to be listed.
 */
const A03_METHOD_NAMES: Record<keyof A03Methods, true> = {
  getSocObservations: true, getSocRecord: true, listCti: true, getCti: true, getCtiSharing: true, getAiAvailability: true, listAiJobs: true,
  getAiJob: true, listRegistryCommitments: true, getRegistryCommitment: true, listMerkleBatches: true, getMerkleBatch: true, getChecksumEvidence: true,
};
function lazyA03Methods(h: Parameters<typeof import('./syntheticA03').createA03Methods>[0]): A03Methods {
  let loaded: Promise<A03Methods> | null = null;
  const load = () => (loaded ??= import('./syntheticA03').then((m) => m.createA03Methods(h)));
  return Object.fromEntries(
    (Object.keys(A03_METHOD_NAMES) as (keyof A03Methods)[]).map((name) => [name, (...args: unknown[]) => load().then((m) => (m[name] as (...a: unknown[]) => unknown)(...args))]),
  ) as unknown as A03Methods;
}

/** A04 methods: same lazy pattern, so A04 fixtures and crypto stay out of the initial bundle. */
const A04_METHOD_NAMES: Record<keyof A04Methods, true> = {
  getVerificationCatalog: true, getVerificationPackage: true, listReports: true, getReport: true, listAuditEntries: true, getAuditEntry: true,
  getAuditSegment: true, getSystemHealth: true,
};
function lazyA04Methods(h: Parameters<typeof import('./syntheticA04').createA04Methods>[0]): A04Methods {
  let loaded: Promise<A04Methods> | null = null;
  const load = () => (loaded ??= import('./syntheticA04').then((m) => m.createA04Methods(h)));
  return Object.fromEntries(
    (Object.keys(A04_METHOD_NAMES) as (keyof A04Methods)[]).map((name) => [name, (...args: unknown[]) => load().then((m) => (m[name] as (...a: unknown[]) => unknown)(...args))]),
  ) as unknown as A04Methods;
}

const PROVENANCE: Provenance = { mode: 'SYNTHETIC', fixtureSet: FIXTURE_SET, adapter: 'synthetic-adapter' };

function deepFreeze<T>(o: T): T {
  if (o && typeof o === 'object' && !Object.isFrozen(o)) {
    Object.freeze(o);
    for (const v of Object.values(o as Record<string, unknown>)) deepFreeze(v);
  }
  return o;
}
deepFreeze(ASSETS);
deepFreeze(ORGANIZATIONS);
deepFreeze(PRINCIPALS);
deepFreeze(COMMAND_OVERVIEW);

const clone = <T,>(v: T): T => structuredClone(v);

/** Any non-execute grant on any listed capability (execute is a service effect, not a UI read). */
function hasAnyGrant(actorId: string, caps: string[]): boolean {
  return caps.some((c) => READ_OPS.some((o) => findGrant(actorId, c, o)));
}

const capsOf = (slug: string) => SECTIONS.find((s) => s.slug === slug)?.projectionCapabilities ?? [];
/** Projection capabilities per A01 section; single source shared with navigation (sections.ts). */
export const SECTION_CAPS = {
  command: capsOf('command'),
  assets: capsOf('assets'),
  organizations: capsOf('organizations'),
  users: capsOf('users-and-roles'),
};

let correlationCounter = 0;
function correlationId(): string {
  correlationCounter += 1;
  return `corr-syn-${String(correlationCounter).padStart(6, '0')}`;
}

export interface SyntheticAdapterOptions {
  latencyMs?: number;
  getScenario?: () => FixtureScenario;
}

export interface SimulatedRequestRecord {
  requestId: string;
  at: string;
  actorId: string;
  principalId: string;
  req: SimulatedActionRequest;
}

type SyntheticAdapter = DataAdapter & {
  simulatedLog: readonly SimulatedRequestRecord[];
  setScenario: (scenario: FixtureScenario) => void;
};

export function createSyntheticAdapter(opts: SyntheticAdapterOptions = {}): SyntheticAdapter {
  const latency = opts.latencyMs ?? 250;
  let activeScenario: FixtureScenario = 'nominal';
  const scenario = opts.getScenario ?? (() => activeScenario);
  const log: SimulatedRequestRecord[] = [];

  async function respond<T>(produce: () => ViewResult<T>, partialParts?: string[], patchPartial?: (d: T) => T): Promise<ViewResult<T>> {
    const s = scenario();
    await new Promise((r) => setTimeout(r, s === 'slow' ? Math.max(latency, 2500) : latency));
    if (s === 'error') return { state: 'error', message: 'Synthetic fault injected: projection query failed.', correlationId: correlationId(), provenance: PROVENANCE };
    if (s === 'unavailable') return { state: 'unavailable', dependency: 'Projection service (synthetic)', lastObserved: FIXTURE_NOW, provenance: PROVENANCE };
    const res = produce();
    if (res.state !== 'ready') return res;
    if (s === 'empty') return { state: 'empty', asOf: res.asOf, provenance: PROVENANCE };
    if (s === 'partial' && partialParts) {
      return { state: 'partial', data: patchPartial ? patchPartial(res.data) : res.data, asOf: res.asOf, missingParts: partialParts, provenance: PROVENANCE };
    }
    return res;
  }
  const ready = <T,>(data: T): ViewResult<T> => ({ state: 'ready', data, asOf: FIXTURE_NOW, provenance: PROVENANCE });
  const denied = <T,>(): ViewResult<T> => ({ state: 'denied', provenance: PROVENANCE });

  const adapter: SyntheticAdapter = {
    id: 'synthetic-adapter',
    mode: 'SYNTHETIC',
    simulatedLog: log,
    setScenario(next) { activeScenario = next; },
    ...createForensicMethods({ respond, ready, denied }),
    ...lazyA03Methods({ respond, ready, denied }),
    ...lazyA04Methods({ respond, ready, denied }),

    getCommandOverview(scope) {
      return respond<CommandOverviewVM>(
        () => {
          if (!hasAnyGrant(scope.actorId, SECTION_CAPS.command)) return denied();
          const data = clone(COMMAND_OVERVIEW) as CommandOverviewVM;
          if (!findGrant(scope.actorId, 'CAP-21-01', 'read') && !hasAnyGrant(scope.actorId, ['CAP-21-02'])) {
            // Stakeholder: published projection only (FRONTEND_FUNCTIONAL_SPECIFICATION DASH-01).
            data.assessments = [];
            data.missingEvidence = [];
            data.activity = [];
            data.incidents = data.incidents.filter((i) => i.status === 'CLOSED');
            data.projectionNote = 'Published projection only: trust assessments, evidence gaps and activity are not part of this simulated role’s view.';
          }
          return ready(data);
        },
        ['Security event trends', 'Service availability'],
        (d) => ({ ...d, eventTrends: [], services: [] }),
      );
    },

    listAssets(scope, q: AssetQuery) {
      return respond<Page<AssetVM>>(
        () => {
          if (!hasAnyGrant(scope.actorId, SECTION_CAPS.assets)) return denied();
          const visible = ASSETS.filter((a) => a.owningOrgId === scope.tenantId);
          const text = q.text.trim().toLowerCase().slice(0, 200);
          const filtered = visible.filter((a) => {
            if (q.assetClass && a.assetClass !== q.assetClass) return false;
            if (q.lifecycle && parseLifecycle(a.lifecycle) !== q.lifecycle) return false;
            if (q.evidence) {
              const outcomes = a.evidence.map((e) => parseOutcome(e.integrity).outcome);
              if (q.evidence === 'NONE' ? outcomes.length > 0 : !outcomes.includes(q.evidence as never)) return false;
            }
            if (!text) return true;
            return (
              a.id.toLowerCase().includes(text) ||
              a.name.toLowerCase().includes(text) ||
              a.aliases.some((al) => al.value.toLowerCase().includes(text)) ||
              a.collectors.some((c) => c.id.toLowerCase().includes(text))
            );
          });
          const size = Math.min(Math.max(1, q.pageSize), 100);
          const start = (Math.max(1, q.page) - 1) * size;
          return ready({ items: clone(filtered.slice(start, start + size)) as AssetVM[], total: filtered.length, scopeTotal: visible.length });
        },
        ['Collector associations'],
        (p) => ({ ...p, items: p.items.map((a) => ({ ...a, collectors: [] })) }),
      );
    },

    getAsset(scope, id) {
      return respond<AssetVM>(() => {
        if (!hasAnyGrant(scope.actorId, SECTION_CAPS.assets)) return denied();
        const a = ASSETS.find((x) => x.id === id && x.owningOrgId === scope.tenantId);
        // Not found and out-of-scope are indistinguishable (no identifier discovery).
        return a ? ready(clone(a) as AssetVM) : denied();
      });
    },

    listOrganizations(scope) {
      return respond<OrganizationVM[]>(() => {
        if (!hasAnyGrant(scope.actorId, SECTION_CAPS.organizations)) return denied();
        const platform = Boolean(findGrant(scope.actorId, 'CAP-02-01', 'approve'));
        const memberDetail = hasAnyGrant(scope.actorId, ['CAP-02-02']);
        const orgs = (platform ? ORGANIZATIONS : ORGANIZATIONS.filter((o) => o.id === scope.tenantId)).map((o) => {
          const c = clone(o) as OrganizationVM;
          if (!memberDetail) c.membership = null;
          c.pendingApprovals = c.pendingApprovals.filter((p) => hasAnyGrant(scope.actorId, [p.capabilityId]) && (platform ? p.kind === 'PROVISIONING' : true));
          return c;
        });
        return ready(orgs);
      });
    },

    getOrganization(scope, id) {
      return adapter.listOrganizations(scope).then((r) => {
        if (r.state !== 'ready') return r as ViewResult<OrganizationVM>;
        const o = r.data.find((x) => x.id === id);
        return o ? { ...r, data: o } : denied<OrganizationVM>();
      });
    },

    listPrincipals(scope, q: PrincipalQuery) {
      return respond<PrincipalVM[]>(() => {
        if (!hasAnyGrant(scope.actorId, SECTION_CAPS.users)) return denied();
        const platform = Boolean(findGrant(scope.actorId, 'CAP-01-02', 'approve')) && Boolean(findGrant(scope.actorId, 'CAP-02-01', 'approve'));
        const text = q.text.trim().toLowerCase().slice(0, 200);
        const list = PRINCIPALS.filter((p) => (platform ? true : p.tenantId === scope.tenantId)).filter((p) => {
          if (q.kind && p.kind !== q.kind) return false;
          if (q.status && parseLifecycle(p.status) !== q.status) return false;
          if (q.role && !p.roles.some((r) => r.actorProfile === q.role)) return false;
          if (text && !(p.id.toLowerCase().includes(text) || p.displayName.toLowerCase().includes(text))) return false;
          return true;
        });
        return ready(clone(list) as PrincipalVM[]);
      });
    },

    getPrincipal(scope, id) {
      return adapter.listPrincipals(scope, { text: '', role: '', status: '', kind: '' }).then((r) => {
        if (r.state !== 'ready') return r as ViewResult<PrincipalVM>;
        const p = r.data.find((x) => x.id === id);
        return p ? { ...r, data: p } : denied<PrincipalVM>();
      });
    },

    async simulateAction(scope, req): Promise<SimulatedActionResult> {
      await new Promise((r) => setTimeout(r, Math.min(latency, 150)));
      const proj = projectAction(scope.actorId, req.capabilityId, req.operation, { principalId: scope.principalId, requesterId: req.requesterId });
      if (!proj.allowed) return { outcome: 'DENIED', reason: proj.reason };
      const errors: Record<string, string> = {};
      const purpose = typeof req.purpose === 'string' ? req.purpose.trim() : '';
      if (purpose.length < 8) errors.purpose = 'State a purpose of at least 8 characters.';
      else if (purpose.length > 280) errors.purpose = 'Purpose must be 280 characters or fewer.';
      // eslint-disable-next-line no-control-regex
      else if (/[\u0000-\u001f\u007f]/.test(purpose)) errors.purpose = 'Purpose contains control characters.';
      if (req.expiresAt !== undefined) {
        const t = Date.parse(req.expiresAt);
        const now = Date.parse(FIXTURE_NOW);
        if (!/^\d{4}-\d{2}-\d{2}$/.test(req.expiresAt) || Number.isNaN(t)) errors.expiresAt = 'Enter a valid date (YYYY-MM-DD).';
        else if (t <= now) errors.expiresAt = 'Expiry must be after the fixture reference date 2026-12-06.';
        else if (t > now + 365 * 86400_000) errors.expiresAt = 'Expiry must be within 365 days.';
      }
      if (Object.keys(errors).length) return { outcome: 'INVALID_INPUT', errors };
      const requestId = `SIM-REQ-${String(log.length + 1).padStart(4, '0')}`;
      log.push({ requestId, at: new Date().toISOString(), actorId: scope.actorId, principalId: scope.principalId, req: { ...req, purpose } });
      return {
        outcome: 'SIMULATED_REQUEST_RECORDED',
        requestId,
        note: 'Simulated only: nothing was submitted, approved or changed. Protected fixture state is unchanged.',
      };
    },
  };
  return adapter;
}
