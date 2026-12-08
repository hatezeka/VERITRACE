import { useState } from 'react';
import { inventoryFor } from '../domain/inventory';
import { AUDIT_OUTCOME } from '../domain/vocabulary';
import { distinct, filterAudit, paginate } from '../domain/lists';
import { Badge, LiveView, Mono, SectionHeader, fmtTime, useLive, useStore } from '../ui/core';
import type { AuditEntry } from '../api/schemas';
import { Card } from '../../components/ui/Card';
import { DataTable } from '../../components/ui/DataTable';
import { FilterBar } from '../../components/ui/FilterBar';
import { SearchInput, Select } from '../../components/ui/Input';
import { Pagination } from '../../components/ui/Pagination';
import { Alert } from '../../components/ui/Alert';
import { TonePill } from '../../components/forensic/Forensic';

export function AuditLive() {
  const store = useStore();
  const load = useLive('audit:list', (signal) => store.endpoints.audit({ signal }));
  const [q, setQ] = useState('');
  const [outcome, setOutcome] = useState('');
  const [action, setAction] = useState('');
  const [page, setPage] = useState(1);
  return (
    <div className="flex flex-col gap-4">
      <SectionHeader inv={inventoryFor('DASH-12')} />
      <LiveView load={load} what="audit entries">
        {({ items, chain }) => {
          const filtered = filterAudit(items, { q, outcome, action });
          const pg = paginate(filtered, page, 25);
          return (
            <>
              <div data-testid="audit-chain">
                {chain.valid
                  ? <Alert tone="success" title="Audit hash chain verified by the server">All {chain.entries} tenant entries recompute to head <Mono value={chain.head} short label="audit head" />. This is the server’s recomputation, reported here; it is not re-computed in the browser.</Alert>
                  : <Alert tone="error" title="Audit hash chain BROKEN">The server reports the chain breaks at sequence {chain.first_invalid_seq ?? 'unknown'} ({chain.entries} entries). Entries after the break cannot be relied on.</Alert>}
              </div>
              <Card title="Audit trail" subtitle={`${items.length} newest entries (maximum 200), newest first.`}>
                <div className="flex flex-col gap-3">
                  <FilterBar label="Audit filters" activeCount={[q, outcome, action].filter(Boolean).length} onReset={() => { setQ(''); setOutcome(''); setAction(''); setPage(1); }} summary={`${filtered.length} of ${items.length} shown`}>
                    <SearchInput label="Search audit entries" placeholder="Search action, resource, correlation…" value={q} onChange={(v) => { setQ(v); setPage(1); }} />
                    <Select className="sm:w-60" aria-label="Action" value={action} onChange={(e) => { setAction(e.target.value); setPage(1); }} options={[{ value: '', label: 'All actions' }, ...distinct(items, (a) => a.action).map((s) => ({ value: s, label: s }))]} />
                    <Select className="sm:w-60" aria-label="Outcome" value={outcome} onChange={(e) => { setOutcome(e.target.value); setPage(1); }} options={[{ value: '', label: 'All outcomes' }, ...distinct(items, (a) => a.outcome).map((s) => ({ value: s, label: s }))]} />
                  </FilterBar>
                  <DataTable<AuditEntry> caption="Audit entries" rows={pg.rows} rowKey={(a) => String(a.seq)} initialSort={{ key: 'seq', dir: 'desc' }} empty="No entries match."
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
                  <Pagination page={pg.page} pageSize={pg.pageSize} total={pg.total} onPageChange={setPage} label="Audit pages" />
                  <p className="text-[12px] text-ink-3">Custody audit (CAP-11-01) is not shown because custody records are not published in this product version. <TonePill tone="neutral" label="Custody audit unavailable" testValue="CUSTODY_AUDIT_UNAVAILABLE" /></p>
                </div>
              </Card>
            </>
          );
        }}
      </LiveView>
    </div>
  );
}
