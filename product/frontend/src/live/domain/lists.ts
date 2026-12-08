/**
 * Client-side filtering and paging over the bounded windows the MEC04.02 API returns (evidence: newest
 * 100, intents: newest 200, audit: newest 200). Pure and unit tested. Rendering is always limited to one
 * page so large windows never render unbounded tables.
 */
import type { AuditEntry, EvidenceListItem, Intent, PackageSummary } from '../api/schemas';
import { intentHeadline, registryStatusHeadline, type AssuranceClass } from './assurance';

export const PAGE_SIZES = [10, 25, 50] as const;
export const MAX_RENDERED_ROWS = 50;

export interface PageOf<T> { rows: T[]; page: number; pageSize: number; total: number; pages: number }

export function paginate<T>(items: readonly T[], page: number, pageSize: number): PageOf<T> {
  const size = Math.min(Math.max(1, Math.floor(pageSize) || 25), MAX_RENDERED_ROWS);
  const pages = Math.max(1, Math.ceil(items.length / size));
  const p = Math.min(Math.max(1, Math.floor(page) || 1), pages);
  return { rows: items.slice((p - 1) * size, p * size), page: p, pageSize: size, total: items.length, pages };
}

const norm = (s: string) => s.trim().toLowerCase();

export interface EvidenceFilter { q: string; state: string; cls: AssuranceClass | '' }
export function filterEvidence(items: readonly EvidenceListItem[], f: EvidenceFilter): EvidenceListItem[] {
  const q = norm(f.q);
  return items.filter((e) =>
    (!f.state || e.state === f.state)
    && (!f.cls || registryStatusHeadline(e.registry_status).cls === f.cls)
    && (!q || [e.evidence_id, e.source_id, e.raw_sha256, e.media_type, e.original_name ?? ''].some((v) => norm(v).includes(q))));
}

export interface IntentFilter { q: string; state: string; subject: string; cls: AssuranceClass | '' }
export function filterIntents(items: readonly Intent[], f: IntentFilter): Intent[] {
  const q = norm(f.q);
  return items.filter((i) =>
    (!f.state || i.state === f.state)
    && (!f.subject || i.subject_type === f.subject)
    && (!f.cls || intentHeadline(i).cls === f.cls)
    && (!q || [i.intent_id, i.subject_id, i.tar_id ?? '', i.reason ?? '', i.payload_sha256].some((v) => norm(v).includes(q))));
}

export interface AuditFilter { q: string; outcome: string; action: string }
export function filterAudit(items: readonly AuditEntry[], f: AuditFilter): AuditEntry[] {
  const q = norm(f.q);
  return items.filter((a) =>
    (!f.outcome || a.outcome === f.outcome)
    && (!f.action || a.action === f.action)
    && (!q || [a.action, a.resource_type ?? '', a.resource_id ?? '', a.correlation_id ?? '', a.principal_id ?? '', a.entry_hash].some((v) => norm(v).includes(q))));
}

export function filterPackages(items: readonly PackageSummary[], f: { q: string; state: string }): PackageSummary[] {
  const q = norm(f.q);
  return items.filter((p) => (!f.state || p.state === f.state) && (!q || [p.package_id, p.evidence_id, p.package_sha256 ?? ''].some((v) => norm(v).includes(q))));
}

/** Distinct values for filter options, sorted, bounded. */
export function distinct<T>(items: readonly T[], pick: (x: T) => string | null | undefined, max = 50): string[] {
  return [...new Set(items.map(pick).filter((v): v is string => !!v))].sort().slice(0, max);
}

/** Counts by key (Command overview). */
export function countBy<T>(items: readonly T[], key: (x: T) => string): Array<{ key: string; n: number }> {
  const m = new Map<string, number>();
  for (const it of items) m.set(key(it), (m.get(key(it)) ?? 0) + 1);
  return [...m.entries()].map(([k, n]) => ({ key: k, n })).sort((a, b) => b.n - a.n || a.key.localeCompare(b.key));
}
