/**
 * Typed bindings to the MEC04.02 product routes (product/src/veritrace/api.py). One function per route;
 * the operation string is the server-side authorization operation the route checks, used ONLY to decide
 * what to show. The server remains the authority: every call is authorized again by the API.
 */
import type { ApiClient, RequestOptions } from './client';
import * as S from './schemas';

const id = (v: string) => {
  if (!/^[0-9a-f-]{36}$/i.test(v)) throw new Error('invalid identifier');
  return encodeURIComponent(v);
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
  { key: 'batch.list', method: 'GET', path: '/batches', operation: 'batch.read' },
  { key: 'package.list', method: 'GET', path: '/packages', operation: 'package.read' },
  { key: 'package.detail', method: 'GET', path: '/packages/{package_id}', operation: 'package.read' },
  { key: 'package.approve', method: 'POST', path: '/packages/{package_id}/approve', operation: 'package.approve' },
  { key: 'package.download', method: 'GET', path: '/packages/{package_id}/download', operation: 'package.release' },
  { key: 'package.verify', method: 'POST', path: '/packages/{package_id}/verify', operation: 'package.verify' },
  { key: 'audit.list', method: 'GET', path: '/audit', operation: 'audit.read' },
  { key: 'identity.users', method: 'GET', path: '/users', operation: 'identity.read' },
  { key: 'system.health', method: 'GET', path: '/system/health', operation: 'health.read' },
] as const;
export type RouteKey = (typeof ROUTES)[number]['key'];

export function createEndpoints(api: ApiClient) {
  return {
    login: (tenant: string, username: string, password: string, o?: RequestOptions) =>
      api.post('/auth/login', { tenant, username, password }, S.LoginResponse, o).then((r) => r.data),
    logout: (o?: RequestOptions) => api.postEmpty('/auth/logout', o),
    me: (o?: RequestOptions) => api.get('/auth/me', S.Principal, o),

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

    audit: (o?: RequestOptions) => api.get('/audit', S.AuditList, o),
    users: (o?: RequestOptions) => api.get('/users', S.UserList, o).then((r) => r.items),
    systemHealth: (o?: RequestOptions) => api.get('/system/health', S.SystemHealth, o),
  };
}
export type Endpoints = ReturnType<typeof createEndpoints>;
