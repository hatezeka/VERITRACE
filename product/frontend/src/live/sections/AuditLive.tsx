import { useState } from 'react';
import { inventoryFor } from '../domain/inventory';
import { AUDIT_OUTCOME } from '../domain/vocabulary';
import { Badge, Button, LiveView, Mono, SectionHeader, fmtTime, useLive, useStore } from '../ui/core';
import type { AuditQuery } from '../api/endpoints';
import type { AuditEntry } from '../api/schemas';
import { Card } from '../../components/ui/Card';
import { DataTable } from '../../components/ui/DataTable';
import { FilterBar } from '../../components/ui/FilterBar';
import { Input, Select } from '../../components/ui/Input';
import { Alert } from '../../components/ui/Alert';
import { FormField } from '../../components/ui/FormField';

/** Outcomes the server filter accepts (MEC05 api.py list_audit). */
const SERVER_OUTCOMES = ['SUCCESS', 'DENIED', 'FAILED', 'NOT_FOUND', 'CONFLICT', 'PENDING'] as const;
const PAGE = 50;

/**
 * DASH-12 Audit. F03.01 (C2): filtering and paging are done by the server (action prefix, outcome, resource id,
 * `before_seq` cursor, limit ≤ 200) instead of over a fixed browser window. Custody actions (custody.*) appear here,
 * but custody holders are never derived from audit entries.
 */
export function AuditLive() {
  const store = useStore();
  const [draft, setDraft] = useState({ actionPrefix: '', outcome: '', resourceId: '' });
  const [applied, setApplied] = useState(draft);
  const [cursors, setCursors] = useState<number[]>([]); // stack of before_seq values; empty = newest page
  const before = cursors.length ? cursors[cursors.length - 1] : undefined;
  const filter: AuditQuery = { actionPrefix: applied.actionPrefix || undefined, outcome: applied.outcome || undefined, resourceId: applied.resourceId || undefined, beforeSeq: before, limit: PAGE };
  const key = `audit:${applied.actionPrefix}|${applied.outcome}|${applied.resourceId}|${before ?? ''}`;
  const load = useLive(key, (signal) => store.endpoints.audit({ signal, filter }), { cache: false });
  const prefixErr = draft.actionPrefix && !/^[A-Za-z0-9_.:-]{1,64}$/.test(draft.actionPrefix) ? 'Use 1–64 letters, digits, dot, underscore, colon or hyphen.' : null;
  const resErr = draft.resourceId.length > 64 ? 'At most 64 characters.' : null;
  const apply = () => { setApplied(draft); setCursors([]); };
  return (
    <div className="flex flex-col gap-4">
      <SectionHeader inv={inventoryFor('DASH-12')} />
      <Card title="Server filters" subtitle="Applied by the product API; pages are read with a sequence cursor so they stay consistent while new entries arrive.">
        <FilterBar label="Audit filters" activeCount={[applied.actionPrefix, applied.outcome, applied.resourceId].filter(Boolean).length}
          onReset={() => { const z = { actionPrefix: '', outcome: '', resourceId: '' }; setDraft(z); setApplied(z); setCursors([]); }} summary={`Page ${cursors.length + 1}`}>
          <FormField label="Action prefix" error={prefixErr}><Input value={draft.actionPrefix} placeholder="custody. or forensic." onChange={(e) => setDraft({ ...draft, actionPrefix: e.target.value })} maxLength={64} /></FormField>
          <FormField label="Outcome"><Select value={draft.outcome} onChange={(e) => setDraft({ ...draft, outcome: e.target.value })} options={[{ value: '', label: 'All outcomes' }, ...SERVER_OUTCOMES.map((o) => ({ value: o, label: o }))]} /></FormField>
          <FormField label="Resource id" error={resErr}><Input value={draft.resourceId} onChange={(e) => setDraft({ ...draft, resourceId: e.target.value })} maxLength={64} /></FormField>
          <div className="flex items-end"><Button variant="primary" disabled={!!prefixErr || !!resErr} onClick={apply}>Apply</Button></div>
        </FilterBar>
      </Card>
      <LiveView load={load} what="audit entries">
        {({ items, chain, next_before_seq }) => (
          <>
            <div data-testid="audit-chain">
              {chain.valid
                ? <Alert tone="success" title="Audit hash chain verified by the server">All {chain.entries} tenant entries recompute to head <Mono value={chain.head} short label="audit head" />. This is the server’s recomputation, reported here; it is not re-computed in the browser.</Alert>
                : <Alert tone="error" title="Audit hash chain BROKEN">The server reports the chain breaks at sequence {chain.first_invalid_seq ?? 'unknown'} ({chain.entries} entries). Entries after the break cannot be relied on.</Alert>}
            </div>
            <Card title="Audit trail" subtitle={`${items.length} entr${items.length === 1 ? 'y' : 'ies'} on this page (server page size ${PAGE}), newest first.`}>
              <div className="flex flex-col gap-3">
                <DataTable<AuditEntry> caption="Audit entries" rows={items} rowKey={(a) => String(a.seq)} initialSort={{ key: 'seq', dir: 'desc' }} empty="No entries match the server filters."
                  columns={[
                    { key: 'seq', header: 'Seq', rowHeader: true, render: (a) => <span className="tabular-nums">{a.seq}</span>, sortValue: (a) => a.seq },
                    { key: 'time', header: 'Time', render: (a) => <span className="whitespace-nowrap text-[12px]">{fmtTime(a.occurred_at)}</span> },
                    { key: 'action', header: 'Action', render: (a) => <span className="font-mono text-[12px]">{a.action}</span> },
                    { key: 'outcome', header: 'Outcome', render: (a) => <Badge vocab={AUDIT_OUTCOME} value={a.outcome} context="Outcome" /> },
                    { key: 'resource', header: 'Resource', render: (a) => <span className="text-[12px]">{a.resource_type ?? '—'} <Mono value={a.resource_id} short label="resource ID" /></span> },
                    { key: 'principal', header: 'Principal', render: (a) => <Mono value={a.principal_id} short label="principal ID" /> },
                    { key: 'cid', header: 'Correlation', render: (a) => <Mono value={a.correlation_id} short label="correlation ID" /> },
                    { key: 'hash', header: 'Entry hash', render: (a) => <Mono value={a.entry_hash} short label="entry hash" /> },
                  ]} />
                <nav aria-label="Audit pages" className="flex flex-wrap items-center gap-2" data-testid="audit-cursor">
                  <Button size="sm" disabled={cursors.length === 0} onClick={() => setCursors([])}>Newest</Button>
                  <Button size="sm" disabled={cursors.length === 0} onClick={() => setCursors(cursors.slice(0, -1))}>Newer</Button>
                  <Button size="sm" disabled={next_before_seq === null} onClick={() => next_before_seq !== null && setCursors([...cursors, next_before_seq])}>Older</Button>
                  <span className="text-[12px] text-ink-3">{next_before_seq === null ? 'End of the filtered trail.' : `Next page starts before sequence ${next_before_seq}.`}</span>
                </nav>
                <p className="text-[12px] text-ink-3">Custody actions are listed here as audit entries (action prefix <span className="font-mono">custody.</span>). Custody holders come only from the custody timeline (DASH-04). Purpose and policy version are not part of the audit entry contract (BR-F0301-05).</p>
              </div>
            </Card>
          </>
        )}
      </LiveView>
    </div>
  );
}
