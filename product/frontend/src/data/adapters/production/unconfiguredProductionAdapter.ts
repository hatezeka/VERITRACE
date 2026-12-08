/**
 * Placeholder for the FUTURE production adapter.
 *
 * Deliberately unimplemented: no endpoint, host or loopback address is configured, and no
 * request is made. Every read returns `unavailable` and every action is denied, so selecting
 * this adapter can never fabricate data or a verification outcome. Implementation requires the
 * approved IF-31 projection contract and the interface decisions listed in
 * docs/cloud/package-a/a01/A01_INTEGRATION_HANDOFF.md.
 */
import type { DataAdapter } from '../types';
import type { Provenance, ViewResult } from '../../../domain/viewModels';

const PROVENANCE: Provenance = { mode: 'NONE', fixtureSet: 'none', adapter: 'production-unconfigured' };

function unavailable<T>(): Promise<ViewResult<T>> {
  return Promise.resolve({ state: 'unavailable', dependency: 'VERITRACE API (not configured; contract unapproved)', lastObserved: null, provenance: PROVENANCE });
}

export function createUnconfiguredProductionAdapter(): DataAdapter {
  return {
    id: 'production-unconfigured',
    mode: 'PRODUCTION_UNCONFIGURED',
    getCommandOverview: () => unavailable(),
    listAssets: () => unavailable(),
    getAsset: () => unavailable(),
    listOrganizations: () => unavailable(),
    getOrganization: () => unavailable(),
    listPrincipals: () => unavailable(),
    getPrincipal: () => unavailable(),
    listEvidence: () => unavailable(),
    getEvidence: () => unavailable(),
    listProjections: () => unavailable(),
    getProjection: () => unavailable(),
    listCustody: () => unavailable(),
    getCustodyTimeline: () => unavailable(),
    listIncidents: () => unavailable(),
    getIncident: () => unavailable(),
    // A03 (DASH-06..09): no SOC/SIEM engine, CTI store, BCBCTI, model service, Registry or chain is configured.
    getSocObservations: () => unavailable(),
    getSocRecord: () => unavailable(),
    listCti: () => unavailable(),
    getCti: () => unavailable(),
    getCtiSharing: () => unavailable(),
    getAiAvailability: () => unavailable(),
    listAiJobs: () => unavailable(),
    getAiJob: () => unavailable(),
    listRegistryCommitments: () => unavailable(),
    getRegistryCommitment: () => unavailable(),
    listMerkleBatches: () => unavailable(),
    getMerkleBatch: () => unavailable(),
    getChecksumEvidence: () => unavailable(),
    // A04 (DASH-10/11/12/16): no package source, report store, audit store or health telemetry is configured.
    getVerificationCatalog: () => unavailable(),
    getVerificationPackage: () => unavailable(),
    listReports: () => unavailable(),
    getReport: () => unavailable(),
    listAuditEntries: () => unavailable(),
    getAuditEntry: () => unavailable(),
    getAuditSegment: () => unavailable(),
    getSystemHealth: () => unavailable(),
    simulateAction: () => Promise.resolve({ outcome: 'DENIED', reason: 'Production adapter is not configured; no action can be performed.' }),
  };
}
