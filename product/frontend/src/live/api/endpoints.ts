/**
 * Typed bindings to the product routes: the 23 api.py routes (22 MEC04.02 + TAR profile registration) and, since F03.01,
 * the 30 MEC05 routes (product/src/veritrace/api_forensics.py, `api_version: mec05.v1`). One function per route;
 * the operation string is the server-side authorization operation the route checks, used ONLY to decide
 * what to show. The server remains the authority: every call is authorized again by the API.
 */
import type { ApiClient, RequestOptions } from './client';
import * as S from './schemas';
import * as M from './mec05';
import { HandoffCustodyProposal, IncidentDetail, IncidentList, type IncidentAction, type IncidentFilter } from './incidents';
import { SocAlert, SocAlertList, SocEventDetail, SocEventList, type AlertAction, type AlertFilter } from './soc';
import { BcbctiObservation, BcbctiReconciliation, BcbctiTracking, CtiGrant, CtiGrants, CtiMatch, CtiMatches, CtiVersion } from './cti';

const id = (v: string) => {
  if (!/^[0-9a-f-]{36}$/i.test(v)) throw new Error('invalid identifier');
  return encodeURIComponent(v);
};

const ctiSegment = (value: string) => {
  if (!value || value.length > 450 || value === '.' || value === '..' || /[/\\]/.test(value)) throw new Error('invalid CTI reference');
  return encodeURIComponent(value);
};

/** Route inventory used by the API integration matrix and the authorization-aware navigation. */
export const ROUTES = [
  { key: 'auth.login', method: 'POST', path: '/auth/login', operation: null },
  { key: 'auth.logout', method: 'POST', path: '/auth/logout', operation: null },
  { key: 'auth.me', method: 'GET', path: '/auth/me', operation: null },
  { key: 'evidence.list', method: 'GET', path: '/evidence', operation: 'evidence.read' },
  { key: 'evidence.submit', method: 'POST', path: '/evidence', operation: 'evidence.submit' },
  { key: 'evidence.detail', method: 'GET', path: '/evidence/{evidence_id}', operation: 'evidence.read' },
  { key: 'evidence.content', method: 'GET', path: '/evidence/{evidence_id}/content', operation: 'evidence.read_original' },
  { key: 'registry.request', method: 'POST', path: '/evidence/{evidence_id}/commitments', operation: 'registry.request' },
  { key: 'package.request', method: 'POST', path: '/evidence/{evidence_id}/packages', operation: 'package.request' },
  { key: 'registry.intents', method: 'GET', path: '/registry/intents', operation: 'registry.read' },
  { key: 'registry.intent', method: 'GET', path: '/registry/intents/{intent_id}', operation: 'registry.read' },
  { key: 'registry.reconcile', method: 'POST', path: '/registry/intents/{intent_id}/reconcile', operation: 'registry.reconcile' },
  { key: 'registry.requalify', method: 'POST', path: '/registry/intents/{intent_id}/requalifications', operation: 'registry.requalify' },
  { key: 'registry.profile.register', method: 'POST', path: '/registry/profiles/{name}', operation: 'registry.request' },
  { key: 'batch.list', method: 'GET', path: '/batches', operation: 'batch.read' },
  { key: 'package.list', method: 'GET', path: '/packages', operation: 'package.read' },
  { key: 'package.detail', method: 'GET', path: '/packages/{package_id}', operation: 'package.read' },
  { key: 'package.approve', method: 'POST', path: '/packages/{package_id}/approve', operation: 'package.approve' },
  { key: 'package.download', method: 'GET', path: '/packages/{package_id}/download', operation: 'package.release' },
  { key: 'package.verify', method: 'POST', path: '/packages/{package_id}/verify', operation: 'package.verify' },
  { key: 'audit.list', method: 'GET', path: '/audit', operation: 'audit.read' },
  { key: 'identity.users', method: 'GET', path: '/users', operation: 'identity.read' },
  { key: 'system.health', method: 'GET', path: '/system/health', operation: 'health.read' },
  // ---- MEC05 (api_forensics.py, ce489385). The console uses the operation only to decide visibility.
  { key: 'forensic.create', method: 'POST', path: '/forensics/examinations', operation: 'forensic.prepare' },
  { key: 'forensic.list', method: 'GET', path: '/forensics/examinations', operation: 'forensic.read' },
  { key: 'forensic.detail', method: 'GET', path: '/forensics/examinations/{eid}', operation: 'forensic.read' },
  { key: 'forensic.assign', method: 'POST', path: '/forensics/examinations/{eid}/assignments', operation: 'forensic.prepare' },
  { key: 'forensic.scope', method: 'POST', path: '/forensics/examinations/{eid}/evidence', operation: 'forensic.prepare' },
  { key: 'forensic.transition', method: 'POST', path: '/forensics/examinations/{eid}/transitions', operation: 'forensic.prepare' },
  { key: 'forensic.run', method: 'POST', path: '/forensics/examinations/{eid}/runs', operation: 'forensic.prepare' },
  { key: 'forensic.run_detail', method: 'GET', path: '/forensics/examinations/{eid}/runs/{rid}', operation: 'forensic.read' },
  { key: 'forensic.finding', method: 'POST', path: '/forensics/examinations/{eid}/findings', operation: 'forensic.prepare' },
  { key: 'forensic.derived', method: 'POST', path: '/forensics/examinations/{eid}/derived', operation: 'forensic.prepare' },
  { key: 'forensic.timeline_preview', method: 'GET', path: '/forensics/examinations/{eid}/timeline', operation: 'forensic.timeline_read' },
  { key: 'forensic.timeline_publish', method: 'POST', path: '/forensics/examinations/{eid}/timeline', operation: 'forensic.adjudicate' },
  { key: 'forensic.export', method: 'GET', path: '/forensics/examinations/{eid}/export', operation: 'forensic.read' },
  { key: 'forensic.history', method: 'GET', path: '/forensics/examinations/{eid}/history', operation: 'forensic.read' },
  { key: 'forensic.derived_content', method: 'GET', path: '/forensics/derived/{did}/content', operation: 'forensic.read' },
  { key: 'provenance.graph', method: 'GET', path: '/provenance/nodes/{nid}/graph', operation: 'provenance.read' },
  { key: 'provenance.lookup', method: 'GET', path: '/provenance/lookup', operation: 'provenance.read' },
  { key: 'provenance.append', method: 'POST', path: '/provenance/edges', operation: 'provenance.append' },
  { key: 'provenance.dispute', method: 'POST', path: '/provenance/edges/{edge}/disputes', operation: 'provenance.append' },
  { key: 'provenance.conflicts', method: 'GET', path: '/provenance/conflicts', operation: 'provenance.read' },
  { key: 'provenance.review', method: 'POST', path: '/provenance/conflicts/{cid}/reviews', operation: 'provenance.append' },
  { key: 'provenance.consistency', method: 'GET', path: '/provenance/consistency', operation: 'provenance.read' },
  { key: 'custody.propose', method: 'POST', path: '/evidence/{evidence_id}/custody', operation: 'custody.request' },
  { key: 'custody.timeline', method: 'GET', path: '/evidence/{evidence_id}/custody', operation: 'custody.read' },
  { key: 'custody.summary', method: 'GET', path: '/evidence/{evidence_id}/custody/summary', operation: 'custody.read' },
  { key: 'custody.pending', method: 'GET', path: '/custody/actions', operation: 'custody.read' },
  { key: 'custody.action', method: 'GET', path: '/custody/actions/{aid}', operation: 'custody.read' },
  { key: 'custody.decide', method: 'POST', path: '/custody/actions/{aid}/decision', operation: 'custody.approve' },
  { key: 'custody.record', method: 'POST', path: '/custody/actions/{aid}/record', operation: 'custody.request' },
  { key: 'custody.decline', method: 'POST', path: '/custody/actions/{aid}/decline', operation: 'custody.request' },
  { key: 'custody.challenge', method: 'POST', path: '/custody/actions/{aid}/challenge', operation: 'custody.approve' },
  { key: 'incident.list', method: 'GET', path: '/incidents', operation: 'incident.read' },
  { key: 'incident.detail', method: 'GET', path: '/incidents/{id}', operation: 'incident.read' },
  { key: 'incident.action', method: 'POST', path: '/incidents/{id}/actions/{action}', operation: null },
  { key: 'incident.custody.propose', method: 'POST', path: '/incidents/{id}/handoffs/{handoff}/custody-proposals', operation: 'custody.request' },
  { key: 'soc.event.list', method: 'GET', path: '/soc/events', operation: 'soc.event.read' },
  { key: 'soc.event.detail', method: 'GET', path: '/soc/events/{event_id}', operation: 'soc.event.read' },
  { key: 'soc.alert.list', method: 'GET', path: '/soc/alerts', operation: 'soc.alert.read' },
  { key: 'soc.alert.detail', method: 'GET', path: '/soc/alerts/{id}', operation: 'soc.alert.read' },
  { key: 'soc.alert.action', method: 'POST', path: '/soc/alerts/{id}/actions/{action}', operation: 'soc.alert.triage' },
  { key: 'cti.version', method: 'GET', path: '/cti/objects/{key}', operation: 'cti.read' },
  { key: 'cti.action', method: 'POST', path: '/cti/objects/{key}/actions/{action}', operation: null },
  { key: 'cti.matches', method: 'GET', path: '/cti/matches', operation: 'cti.match.read' },
  { key: 'cti.match', method: 'GET', path: '/cti/matches/{id}', operation: 'cti.match.read' },
  { key: 'cti.grants', method: 'GET', path: '/cti/collections/{collection}/audience-grants', operation: 'bcbcti.audience.read' },
  { key: 'cti.grant.request', method: 'POST', path: '/cti/collections/{collection}/audience-grants', operation: 'bcbcti.audience.request' },
  { key: 'cti.grant.decision', method: 'POST', path: '/cti/audience-grants/{grant}/actions/{action}', operation: null },
  { key: 'bcbcti.observations', method: 'GET', path: '/bcbcti/status-tracking/{id}', operation: 'bcbcti.read' },
  { key: 'bcbcti.observe', method: 'POST', path: '/bcbcti/status-tracking', operation: 'bcbcti.status.execute' },
  { key: 'bcbcti.reconcile', method: 'POST', path: '/cti/objects/{key}/bcbcti-reconciliation', operation: 'bcbcti.read' },
  // CAP-17-01 product submission (bcbcti_submission.py): API-only for now; no console section calls these routes.
  { key: 'bcbcti.submission.prepare', method: 'POST', path: '/cti/objects/{key}/bcbcti-submissions', operation: 'bcbcti.share.request' },
  { key: 'bcbcti.submission', method: 'GET', path: '/bcbcti/submissions/{id}', operation: 'bcbcti.read' },
  { key: 'bcbcti.submission.approve', method: 'POST', path: '/bcbcti/submissions/{id}/approval', operation: 'bcbcti.share.approve' },
  { key: 'bcbcti.submission.dispatch', method: 'POST', path: '/bcbcti/submissions/{id}/dispatch', operation: 'bcbcti.share.execute' },
  { key: 'bcbcti.submission.track', method: 'POST', path: '/bcbcti/submissions/{id}/status-tracking', operation: 'bcbcti.status.execute' },
] as const;
/** Number of routes defined in each backend module (checked against the source in inventory.test.ts). */
export const ROUTE_SOURCES = { 'api.py': 23, 'api_forensics.py': 31, 'api_soc.py': 9, 'api_cti.py': 7, 'api_bcbcti.py': 8 } as const;
export const isMec05Route = (key: RouteKey): boolean => {
  const index = ROUTES.findIndex((r) => r.key === key);
  return index >= ROUTE_SOURCES['api.py'] && index < ROUTE_SOURCES['api.py'] + ROUTE_SOURCES['api_forensics.py'];
};
export type RouteKey = (typeof ROUTES)[number]['key'];

export function createEndpoints(api: ApiClient) {
  return {
    login: (tenant: string, username: string, password: string, o?: RequestOptions) =>
      api.post('/auth/login', { tenant, username, password }, S.LoginResponse, o).then((r) => r.data),
    logout: (o?: RequestOptions) => api.postEmpty('/auth/logout', o),
    me: (o?: RequestOptions) => api.get('/auth/me', S.Principal, o),
    listIncidents: (state?: IncidentFilter, cursor?: string, o?: RequestOptions) =>
      api.get('/incidents', IncidentList, { ...o, query: { state, cursor } }),
    incident: (iid: string, o?: RequestOptions) =>
      api.get(`/incidents/${id(iid)}`, IncidentDetail, o),
    incidentAction: (iid: string, action: IncidentAction, fields: Record<string, unknown>,
      expectedRevision: number, o?: RequestOptions) =>
      api.post(`/incidents/${id(iid)}/actions/${encodeURIComponent(action)}`,
        { ...fields, expected_revision: expectedRevision }, IncidentDetail, o).then((response) => response.data.data),
    proposeHandoffCustody: (iid: string, handoff: string,
      body: { evidence_id: string; expected_predecessor_id: string; reason: string },
      key: string, o: RequestOptions = {}) =>
      api.post(`/incidents/${id(iid)}/handoffs/${id(handoff)}/custody-proposals`, body, HandoffCustodyProposal,
        { ...o, headers: { ...o.headers, 'Idempotency-Key': idemKey(key) } }),
    listSocEvents: (sourceId: string, cursor?: string, o?: RequestOptions) =>
      api.get('/soc/events', SocEventList, { ...o, query: { source_id: sourceId, cursor } }),
    socEvent: (eventId: string, revision?: number, o?: RequestOptions) =>
      api.get(`/soc/events/${id(eventId)}`, SocEventDetail, { ...o, query: { revision: revision?.toString() } }),
    listSocAlerts: (state?: AlertFilter, cursor?: string, o?: RequestOptions) =>
      api.get('/soc/alerts', SocAlertList, { ...o, query: { state, cursor } }),
    socAlert: (alertId: string, o?: RequestOptions) => api.get(`/soc/alerts/${id(alertId)}`, SocAlert, o),
    socAlertAction: (alertId: string, action: AlertAction, body: Record<string, unknown>, revision: number, o?: RequestOptions) =>
      api.post(`/soc/alerts/${id(alertId)}/actions/${action}`, { ...body, expected_revision: revision }, SocAlert, o),
    ctiVersion: (key: string, o?: RequestOptions) => api.get(`/cti/objects/${ctiSegment(key)}`, CtiVersion, o),
    ctiAction: (key: string, action: 'activate' | 'revoke', body: { expected_revision: number; reason: string; policy_ref?: string },
      o?: RequestOptions) => api.post(`/cti/objects/${ctiSegment(key)}/actions/${action}`, body, CtiVersion, o),
    ctiMatches: (cursor?: string, o?: RequestOptions) => api.get('/cti/matches', CtiMatches, { ...o, query: { cursor } }),
    ctiMatch: (match: string, o?: RequestOptions) => api.get(`/cti/matches/${id(match)}`, CtiMatch, o),
    ctiGrants: (collection: string, o?: RequestOptions) => api.get(`/cti/collections/${ctiSegment(collection)}/audience-grants`, CtiGrants, o),
    ctiRequestGrant: (collection: string, audience: string, o?: RequestOptions) =>
      api.post(`/cti/collections/${ctiSegment(collection)}/audience-grants`, { audience_id: audience }, CtiGrant, o),
    ctiDecideGrant: (grant: string, action: 'approve' | 'decline' | 'revoke', revision: number, o?: RequestOptions) =>
      api.post(`/cti/audience-grants/${id(grant)}/actions/${action}`, { expected_revision: revision }, CtiGrant, o),
    bcbctiTracking: (tracking: string, cursor?: string, o?: RequestOptions) =>
      api.get(`/bcbcti/status-tracking/${id(tracking)}`, BcbctiTracking, { ...o, query: { cursor } }),
    bcbctiObserve: (statusId: string, o?: RequestOptions) =>
      api.post('/bcbcti/status-tracking', { status_id: statusId }, BcbctiObservation, o),
    bcbctiReconcile: (key: string, collection: string, o?: RequestOptions) =>
      api.post(`/cti/objects/${ctiSegment(key)}/bcbcti-reconciliation`, { upstream_collection: collection }, BcbctiReconciliation, o),

    listEvidence: (o?: RequestOptions) => api.get('/evidence', S.EvidenceList, o).then((r) => r.items),
    evidence: (evidenceId: string, o?: RequestOptions) => api.get(`/evidence/${id(evidenceId)}`, S.EvidenceDetail, o),
    evidenceContent: (evidenceId: string, o?: RequestOptions) => api.download(`/evidence/${id(evidenceId)}/content`, o),
    submitEvidence: (file: Blob, meta: { sourceId: string; idempotencyKey: string; mediaType: string; filename?: string; acquiredAt?: string },
      o: RequestOptions & { onProgress?: (sent: number, total: number) => void } = {}) =>
      api.upload('/evidence', file, S.IntakeReceipt, {
        ...o,
        contentType: meta.mediaType,
        headers: { 'Idempotency-Key': meta.idempotencyKey },
        query: { source_id: meta.sourceId, media_type: meta.mediaType, filename: meta.filename, acquired_at: meta.acquiredAt },
      }),
    requestCommitment: (evidenceId: string, o?: RequestOptions) =>
      api.post(`/evidence/${id(evidenceId)}/commitments`, undefined, S.IntentSummary, o),
    requestPackage: (evidenceId: string, o?: RequestOptions) =>
      api.post(`/evidence/${id(evidenceId)}/packages`, undefined, S.PackageDetail, o),

    listIntents: (o?: RequestOptions) => api.get('/registry/intents', S.IntentList, o),
    intent: (intentId: string, o?: RequestOptions) => api.get(`/registry/intents/${id(intentId)}`, S.IntentDetail, o),
    reconcile: (intentId: string, o?: RequestOptions) =>
      api.post(`/registry/intents/${id(intentId)}/reconcile`, undefined, S.ReconcileAccepted, o),
    requalify: (intentId: string, reason: string, o?: RequestOptions) =>
      api.post(`/registry/intents/${id(intentId)}/requalifications`, { reason }, S.Requalification, o),
    listBatches: (o?: RequestOptions) => api.get('/batches', S.BatchList, o).then((r) => r.items),

    listPackages: (o?: RequestOptions & { evidenceId?: string }) =>
      api.get('/packages', S.PackageList, { ...o, query: { evidence_id: o?.evidenceId } }).then((r) => r.items),
    package: (packageId: string, o?: RequestOptions) => api.get(`/packages/${id(packageId)}`, S.PackageDetail, o),
    approvePackage: (packageId: string, o?: RequestOptions) =>
      api.post(`/packages/${id(packageId)}/approve`, undefined, S.PackageDetail, o),
    downloadPackage: (packageId: string, o?: RequestOptions) => api.download(`/packages/${id(packageId)}/download`, o),
    verifyPackage: (packageId: string, o?: RequestOptions) =>
      api.post(`/packages/${id(packageId)}/verify`, undefined, S.VerificationRun, o),

    /**
     * Audit projection. Without filters the response is the MEC04.02 contract; with any filter (MEC05 IF-30) the
     * server applies action_prefix / outcome / resource_id / before_seq / limit and returns `next_before_seq`.
     */
    audit: (o: RequestOptions & { filter?: AuditQuery } = {}) => api.get('/audit', S.AuditList, { ...o, query: auditQuery(o.filter) }),
    users: (o?: RequestOptions) => api.get('/users', S.UserList, o).then((r) => r.items),
    systemHealth: (o?: RequestOptions) => api.get('/system/health', S.SystemHealth, o),

    // ---------------------------------------------------------------- MEC05 forensics (IF-11)
    listExaminations: (o?: RequestOptions) => api.get('/forensics/examinations', M.ExaminationList, o).then((r) => r.items),
    examinationsForEvidence: (evidenceId: string, o?: RequestOptions) =>
      api.get('/forensics/examinations', M.ExaminationList, { ...o, query: { ...o?.query, evidence_id: evidenceId } }),
    examination: (eid: string, o?: RequestOptions) => api.get(`/forensics/examinations/${id(eid)}`, M.ExaminationDetail, o),
    /** Idempotency-Key is required: the caller generates one per form instance and keeps it on retry. */
    createExamination: (body: { title: string; purpose: string }, idempotencyKey: string, o: RequestOptions = {}) =>
      api.post('/forensics/examinations', body, M.ExaminationCreated, { ...o, headers: { ...o.headers, 'Idempotency-Key': idemKey(idempotencyKey) } }),
    assignExaminer: (eid: string, username: string, revoke: boolean, o?: RequestOptions) =>
      api.post(`/forensics/examinations/${id(eid)}/assignments`, revoke ? { username, revoke: true } : { username }, M.ExaminationDetail, o),
    addExaminationEvidence: (eid: string, evidenceId: string, o?: RequestOptions) =>
      api.post(`/forensics/examinations/${id(eid)}/evidence`, { evidence_id: evidenceId }, M.ExaminationDetail, o),
    /** Always sends the displayed revision; a 409 means someone else changed it (never retried automatically). */
    transitionExamination: (eid: string, body: { to_status: string; expected_revision: number; reason?: string }, o?: RequestOptions) =>
      api.post(`/forensics/examinations/${id(eid)}/transitions`, body, M.ExaminationDetail, o),
    startRun: (eid: string, reproduceRunId: string | null, o?: RequestOptions) =>
      api.post(`/forensics/examinations/${id(eid)}/runs`, reproduceRunId ? { reproduce_run_id: reproduceRunId } : {}, M.RunCreated, o),
    run: (eid: string, rid: string, o?: RequestOptions) => api.get(`/forensics/examinations/${id(eid)}/runs/${id(rid)}`, M.RunDetail, o),
    addFinding: (eid: string, body: { statement: string; uncertainty: string; supporting_refs: string[]; interval_ms?: [number, number]; supersedes?: string }, o?: RequestOptions) =>
      api.post(`/forensics/examinations/${id(eid)}/findings`, body, M.FindingCreated, o),
    registerDerived: (eid: string, file: Blob, meta: { parents: string[]; transformation: string; toolName: string; toolVersion: string; purpose: string; mediaType: string },
      o: RequestOptions & { onProgress?: (sent: number, total: number) => void } = {}) =>
      api.upload(`/forensics/examinations/${id(eid)}/derived`, file, M.DerivedCreated, {
        ...o, contentType: 'application/octet-stream',
        query: { parents: meta.parents.join(','), transformation: meta.transformation, tool_name: meta.toolName, tool_version: meta.toolVersion, purpose: meta.purpose, media_type: meta.mediaType },
      }),
    derivedContent: (did: string, o?: RequestOptions) => api.download(`/forensics/derived/${id(did)}/content`, o),
    timelinePreview: (eid: string, o?: RequestOptions) => api.get(`/forensics/examinations/${id(eid)}/timeline`, M.ForensicTimeline, o),
    publishTimeline: (eid: string, o?: RequestOptions) => api.post(`/forensics/examinations/${id(eid)}/timeline`, undefined, M.ForensicTimeline, o),
    /** Validated against the contract, and also returned as received so the download is the server's document. */
    exportExamination: (eid: string, o?: RequestOptions) => api.getWithRaw(`/forensics/examinations/${id(eid)}/export`, M.ForensicExport, o),
    examinationHistory: (eid: string, o?: RequestOptions) => api.get(`/forensics/examinations/${id(eid)}/history`, M.ExaminationHistory, o).then((r) => r.items),

    // ---------------------------------------------------------------- MEC05 provenance (IF-12)
    lookupNode: (type: 'EVIDENCE' | 'DERIVED' | 'CUSTODY_ACTION' | 'ACTIVITY' | 'AGENT', key: string, o: RequestOptions = {}) =>
      api.get('/provenance/lookup', M.NodeView, { ...o, query: { type, key: key.slice(0, 256) } }),
    projection: (nid: string, q: ProjectionQuery, o: RequestOptions = {}) =>
      api.get(`/provenance/nodes/${id(nid)}/graph`, M.Projection, { ...o, query: projectionQuery(q) }),
    appendEdge: (body: { edge_type: string; source_node_id: string; target_node_id: string; evidence_node_id?: string; confidence_basis?: string; event_interval_ms?: [number, number] }, o?: RequestOptions) => {
      if (body.edge_type === 'custody_successor') throw new Error('custody_successor is appended only by the chain-of-custody service');
      return api.post('/provenance/edges', body, M.EdgeAppended, o);
    },
    disputeEdge: (edgeId: string, reason: string, o?: RequestOptions) => api.post(`/provenance/edges/${id(edgeId)}/disputes`, { reason }, M.ConflictCreated, o),
    listConflicts: (o: RequestOptions & { ref?: string } = {}) => api.get('/provenance/conflicts', M.ConflictList, { ...o, query: { ref: o.ref } }).then((r) => r.items),
    reviewConflict: (cid: string, body: { decision: 'UNDER_REVIEW' | 'RESOLVED' | 'REOPENED'; reason: string }, o?: RequestOptions) =>
      api.post(`/provenance/conflicts/${id(cid)}/reviews`, body, M.ConflictReviewed, o),
    consistency: (o?: RequestOptions) => api.get('/provenance/consistency', M.Consistency, o),

    // ---------------------------------------------------------------- MEC05 custody (IF-13)
    custodyTimeline: (evidenceId: string, o?: RequestOptions) => api.get(`/evidence/${id(evidenceId)}/custody`, M.CustodyTimeline, o),
    custodySummary: (evidenceId: string, o?: RequestOptions) =>
      api.get(`/evidence/${id(evidenceId)}/custody/summary`, M.CustodySummary, o),
    proposeCustody: (evidenceId: string, body: CustodyProposal, idempotencyKey: string, o: RequestOptions = {}) =>
      api.post(`/evidence/${id(evidenceId)}/custody`, body, M.CustodyActionResponse, { ...o, headers: { ...o.headers, 'Idempotency-Key': idemKey(idempotencyKey) } }),
    openCustodyActions: (o?: RequestOptions) => api.get('/custody/actions', M.CustodyActionList, o).then((r) => r.items),
    custodyAction: (aid: string, o?: RequestOptions) => api.get(`/custody/actions/${id(aid)}`, M.CustodyActionResponse, o),
    decideCustody: (aid: string, body: { decision: 'APPROVED' | 'DENIED'; reason: string; valid_until?: string }, o?: RequestOptions) =>
      api.post(`/custody/actions/${id(aid)}/decision`, body, M.CustodyActionResponse, o),
    recordCustody: (aid: string, o?: RequestOptions) => api.post(`/custody/actions/${id(aid)}/record`, undefined, M.CustodyActionResponse, o),
    declineCustody: (aid: string, reason: string, o?: RequestOptions) => api.post(`/custody/actions/${id(aid)}/decline`, { reason }, M.CustodyActionResponse, o),
    challengeCustody: (aid: string, reason: string, supportingRefs: string[] = [], o?: RequestOptions) =>
      api.post(`/custody/actions/${id(aid)}/challenge`, supportingRefs.length ? { reason, supporting_refs: supportingRefs } : { reason }, M.CustodyActionResponse, o),
  };
}

const idemKey = (k: string) => {
  if (k.length < 1 || k.length > 128) throw new Error('Idempotency-Key must be 1 to 128 characters');
  return k;
};

export interface AuditQuery { actionPrefix?: string; outcome?: string; resourceId?: string; beforeSeq?: number; limit?: number }
export function auditQuery(f?: AuditQuery): Record<string, string | undefined> | undefined {
  if (!f) return undefined;
  const q: Record<string, string | undefined> = {
    action_prefix: f.actionPrefix ? f.actionPrefix.slice(0, 64) : undefined,
    outcome: f.outcome || undefined,
    resource_id: f.resourceId ? f.resourceId.slice(0, 64) : undefined,
    before_seq: f.beforeSeq !== undefined ? String(Math.max(1, Math.trunc(f.beforeSeq))) : undefined,
    limit: String(Math.min(200, Math.max(1, Math.trunc(f.limit ?? 50)))),
  };
  return q;
}

/** Client defaults (depth 6, nodes 500, fan-out 50); never above the server caps (64, 5,000, 500). */
export const PROJECTION_DEFAULTS = { maxDepth: 6, maxNodes: 500, maxFanout: 50 } as const;
export const PROJECTION_CAPS = { maxDepth: 64, maxNodes: 5000, maxFanout: 500 } as const;
export const PROJECTION_EDGE_TYPES = ['derived_from', 'generated_by', 'performed_by', 'custody_successor', 'reports', 'correlates_with', 'anchored_to'] as const;
export interface ProjectionQuery { direction: 'forward' | 'reverse'; edgeTypes: readonly string[]; maxDepth: number; maxNodes: number; maxFanout: number }
export function projectionQuery(q: ProjectionQuery): Record<string, string> {
  const clamp = (v: number, cap: number) => String(Math.min(cap, Math.max(1, Math.trunc(Number.isFinite(v) ? v : 1))));
  const types = q.edgeTypes.filter((t) => (PROJECTION_EDGE_TYPES as readonly string[]).includes(t)).slice(0, 8);
  return {
    direction: q.direction === 'reverse' ? 'reverse' : 'forward',
    edge_types: (types.length ? types : PROJECTION_EDGE_TYPES).join(','),
    max_depth: clamp(q.maxDepth, PROJECTION_CAPS.maxDepth),
    max_nodes: clamp(q.maxNodes, PROJECTION_CAPS.maxNodes),
    max_fanout: clamp(q.maxFanout, PROJECTION_CAPS.maxFanout),
  };
}

export type CustodyKind = 'ESTABLISH' | 'TRANSFER' | 'EXAMINATION_HANDOVER' | 'RETURN' | 'STORAGE_ASSIGNMENT' | 'CLOSE' | 'CORRECTION';
export interface CustodyProposal {
  kind: CustodyKind; reason: string; expected_predecessor_id?: string; recipient?: string; storage_location?: string; corrects_action_id?: string;
}
export type Endpoints = ReturnType<typeof createEndpoints>;
