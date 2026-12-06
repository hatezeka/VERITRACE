/**
 * Adapter boundary between presentation and data.
 *
 *   sections (presentation) ──► DataAdapter (this interface) ──► synthetic fixtures   [A01, A02, A03]
 *                                                           └──► production adapter    [future, unapproved]
 *
 * The method set is a FRONTEND NEED STATEMENT, not an API contract. The future production
 * adapter must map approved IF-31 projections onto these view models; until Codex approves
 * those contracts, `createUnconfiguredProductionAdapter` returns `unavailable` for every read.
 */
import type {
  AssetQuery, AssetVM, CommandOverviewVM, OrganizationVM, Page, PrincipalQuery, PrincipalVM,
  SimulatedActionResult, SimulatedScope, ViewResult,
} from '../../domain/viewModels';
import type {
  CustodyQuery, CustodySummaryVM, CustodyTimelineVM, EvidenceQuery, EvidenceVM, GraphProjectionVM, IncidentQuery, IncidentVM, ProjectionSummaryVM,
} from '../../domain/forensicViewModels';
import type { A03Methods } from './synthetic/syntheticA03';
import type { A04Methods } from './synthetic/syntheticA04';

export interface SimulatedActionRequest {
  capabilityId: string;
  operation: 'request' | 'approve' | 'manage' | 'prepare' | 'review' | 'adjudicate' | 'release';
  targetId: string;
  purpose: string;
  expiresAt?: string;
  requesterId?: string;
}

/** A03 (DASH-06..09) methods are declared in `A03Methods` (synthetic/syntheticA03.ts): frontend need statements IR-25..IR-37, not contracts. */
/** A04 (DASH-10/11/12/16) methods are declared in `A04Methods` (synthetic/syntheticA04.ts): need statements IR-38 onward, not contracts. */
export interface DataAdapter extends A03Methods, A04Methods {
  readonly id: string;
  readonly mode: 'SYNTHETIC' | 'PRODUCTION_UNCONFIGURED';
  getCommandOverview(scope: SimulatedScope): Promise<ViewResult<CommandOverviewVM>>;
  listAssets(scope: SimulatedScope, query: AssetQuery): Promise<ViewResult<Page<AssetVM>>>;
  getAsset(scope: SimulatedScope, id: string): Promise<ViewResult<AssetVM>>;
  listOrganizations(scope: SimulatedScope): Promise<ViewResult<OrganizationVM[]>>;
  getOrganization(scope: SimulatedScope, id: string): Promise<ViewResult<OrganizationVM>>;
  listPrincipals(scope: SimulatedScope, query: PrincipalQuery): Promise<ViewResult<PrincipalVM[]>>;
  getPrincipal(scope: SimulatedScope, id: string): Promise<ViewResult<PrincipalVM>>;
  // ---- A02 (DASH-02..05). Frontend need statements, not IF-31 contracts. ----
  /** Evidence versions in scope. `id@version` keys address exact immutable versions. */
  listEvidence(scope: SimulatedScope, query: EvidenceQuery): Promise<ViewResult<Page<EvidenceVM>>>;
  /** `key` is `ID@version` (exact) or a bare ID (latest visible version). */
  getEvidence(scope: SimulatedScope, key: string): Promise<ViewResult<{ item: EvidenceVM; versions: number[] }>>;
  listProjections(scope: SimulatedScope): Promise<ViewResult<ProjectionSummaryVM[]>>;
  getProjection(scope: SimulatedScope, id: string): Promise<ViewResult<GraphProjectionVM>>;
  listCustody(scope: SimulatedScope, query: CustodyQuery): Promise<ViewResult<CustodySummaryVM[]>>;
  getCustodyTimeline(scope: SimulatedScope, key: string): Promise<ViewResult<CustodyTimelineVM>>;
  listIncidents(scope: SimulatedScope, query: IncidentQuery): Promise<ViewResult<IncidentVM[]>>;
  getIncident(scope: SimulatedScope, id: string): Promise<ViewResult<IncidentVM>>;
  /** Mock actions are simulated only and MUST NOT change protected fixture state. */
  simulateAction(scope: SimulatedScope, req: SimulatedActionRequest): Promise<SimulatedActionResult>;
}

/** Fixture scenarios used to exercise each view state deterministically. */
export const FIXTURE_SCENARIOS = ['nominal', 'empty', 'partial', 'unavailable', 'error', 'slow'] as const;
export type FixtureScenario = (typeof FIXTURE_SCENARIOS)[number];
