/**
 * Adapter boundary between presentation and data.
 *
 *   sections (presentation) ──► DataAdapter (this interface) ──► synthetic fixtures   [A01]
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

export interface SimulatedActionRequest {
  capabilityId: string;
  operation: 'request' | 'approve' | 'manage';
  targetId: string;
  purpose: string;
  expiresAt?: string;
  requesterId?: string;
}

export interface DataAdapter {
  readonly id: string;
  readonly mode: 'SYNTHETIC' | 'PRODUCTION_UNCONFIGURED';
  getCommandOverview(scope: SimulatedScope): Promise<ViewResult<CommandOverviewVM>>;
  listAssets(scope: SimulatedScope, query: AssetQuery): Promise<ViewResult<Page<AssetVM>>>;
  getAsset(scope: SimulatedScope, id: string): Promise<ViewResult<AssetVM>>;
  listOrganizations(scope: SimulatedScope): Promise<ViewResult<OrganizationVM[]>>;
  getOrganization(scope: SimulatedScope, id: string): Promise<ViewResult<OrganizationVM>>;
  listPrincipals(scope: SimulatedScope, query: PrincipalQuery): Promise<ViewResult<PrincipalVM[]>>;
  getPrincipal(scope: SimulatedScope, id: string): Promise<ViewResult<PrincipalVM>>;
  /** Mock actions are simulated only and MUST NOT change protected fixture state. */
  simulateAction(scope: SimulatedScope, req: SimulatedActionRequest): Promise<SimulatedActionResult>;
}

/** Fixture scenarios used to exercise each view state deterministically. */
export const FIXTURE_SCENARIOS = ['nominal', 'empty', 'partial', 'unavailable', 'error', 'slow'] as const;
export type FixtureScenario = (typeof FIXTURE_SCENARIOS)[number];
