import { useState, type ReactNode } from 'react';
import { ArrowLeft, BadgeCheck, Download, Stamp } from 'lucide-react';
import { href } from '../../app/router';
import { inventoryFor } from '../domain/inventory';
import { verificationHeadline } from '../domain/assurance';
import { CHECK_OUTCOME, PACKAGE_STATE, RUN_STATE } from '../domain/vocabulary';
import { distinct, filterPackages, paginate } from '../domain/lists';
import {
  ActionResult, Badge, Button, Dl, HeadlinePill, LiveView, Mono, NoAccess, SectionHeader, errorText, fmtBytes, fmtTime, saveVerified, useLive, useStore,
} from '../ui/core';
import type { PackageDetail, PackageSummary, VerificationRun, VerifierCheck } from '../api/schemas';
import { ApiError } from '../api/client';
import { Card } from '../../components/ui/Card';
import { DataTable } from '../../components/ui/DataTable';
import { FilterBar } from '../../components/ui/FilterBar';
import { SearchInput, Select } from '../../components/ui/Input';
import { Pagination } from '../../components/ui/Pagination';
import { KeyValue } from '../../components/forensic/Forensic';

const INV = inventoryFor('DASH-10');
type Result = { tone: 'success' | 'error' | 'warning' | 'info'; title: string; body: ReactNode } | null;

export function VerificationLive({ detail }: { detail: string | null }) {
  return detail ? <PackageView id={detail} /> : (
    <div className="flex flex-col gap-4">
      <SectionHeader inv={INV} />
      <PackageList section="independent-verification" />
    </div>
  );
}

export function PackageList({ section }: { section: 'independent-verification' | 'reports' }) {
  const store = useStore();
  const load = useLive(store.can('package.read') ? 'packages:list' : null, (signal) => store.endpoints.listPackages({ signal }));
  const [q, setQ] = useState('');
  const [state, setState] = useState('');
  const [page, setPage] = useState(1);
  if (!store.can('package.read')) return <NoAccess operation="package.read" />;
  return (
    <LiveView load={load} what="packages">
      {(items) => {
        const filtered = filterPackages(items, { q, state });
        const pg = paginate(filtered, page, 25);
        return (
          <Card title="Verification packages" subtitle="Deterministic signed packages (laboratory v0 format). Release is not verification.">
            <div className="flex flex-col gap-3">
              <FilterBar label="Package filters" activeCount={[q, state].filter(Boolean).length} onReset={() => { setQ(''); setState(''); setPage(1); }} summary={`${filtered.length} of ${items.length} shown`}>
                <SearchInput label="Search packages" placeholder="Search package, evidence or SHA-256…" value={q} onChange={(v) => { setQ(v); setPage(1); }} />
                <Select className="sm:w-60" aria-label="Package state" value={state} onChange={(e) => { setState(e.target.value); setPage(1); }} options={[{ value: '', label: 'All states' }, ...distinct(items, (p) => p.state).map((s) => ({ value: s, label: PACKAGE_STATE[s]?.label ?? s }))]} />
              </FilterBar>
              <DataTable<PackageSummary> caption="Verification packages" rows={pg.rows} rowKey={(p) => p.package_id} initialSort={{ key: 'created', dir: 'desc' }} empty="No packages match."
                columns={[
                  { key: 'id', header: 'Package', rowHeader: true, render: (p) => <a className="font-mono text-[12px] text-accent hover:underline" href={href(section === 'reports' ? 'independent-verification' : section, p.package_id)}>{p.package_id.slice(0, 8)}…<span className="sr-only"> open package</span></a> },
                  { key: 'created', header: 'Created', render: (p) => <span className="whitespace-nowrap text-[12px]">{fmtTime(p.created_at)}</span>, sortValue: (p) => p.created_at },
                  { key: 'evidence', header: 'Evidence', render: (p) => <a className="font-mono text-[12px] text-accent hover:underline" href={href('evidence-vault', p.evidence_id)}>{p.evidence_id.slice(0, 8)}…</a> },
                  { key: 'state', header: 'State', render: (p) => <Badge vocab={PACKAGE_STATE} value={p.state} context="Package state" /> },
                  { key: 'scope', header: 'Contents', render: (p) => <span className="text-[12px]">{[p.includes_merkle && 'Merkle proof', p.includes_registry && 'Registry binding'].filter(Boolean).join(' · ') || 'Local integrity only'}</span> },
                  { key: 'size', header: 'Size', render: (p) => fmtBytes(p.size_bytes), className: 'text-right' },
                  { key: 'sha', header: 'Package SHA-256', render: (p) => <Mono value={p.package_sha256} short label="package SHA-256" /> },
                ]} />
              <Pagination page={pg.page} pageSize={pg.pageSize} total={pg.total} onPageChange={setPage} label="Package pages" />
            </div>
          </Card>
        );
      }}
    </LiveView>
  );
}

function PackageView({ id }: { id: string }) {
  const store = useStore();
  const load = useLive(`packages:${id}`, (signal) => store.endpoints.package(id, { signal }));
  return (
    <div className="flex flex-col gap-4">
      <SectionHeader inv={INV}>
        <a href={href('independent-verification')} className="inline-flex w-fit items-center gap-1 text-[13px] text-accent hover:underline"><ArrowLeft aria-hidden="true" size={14} /> Packages</a>
      </SectionHeader>
      <LiveView load={load} what="This package" lines={8}>{(p) => <PackageBody p={p} reload={load.reload} />}</LiveView>
    </div>
  );
}

function PackageBody({ p, reload }: { p: PackageDetail; reload: () => void }) {
  const store = useStore();
  const [result, setResult] = useState<Result>(null);
  const [run, setRun] = useState<VerificationRun | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  const approve = async () => {
    setBusy('approve'); setResult(null);
    try {
      const { data } = await store.endpoints.approvePackage(p.package_id);
      setResult({ tone: 'success', title: 'Package approved', body: `State is now ${data.state}. Approval was accepted by the server under separation of duties.` });
      store.cache.invalidate('packages:'); reload();
    } catch (e) {
      const sod = e instanceof ApiError && (e.kind === 'FORBIDDEN' || e.kind === 'CONFLICT');
      setResult({ tone: 'error', title: sod ? 'Approval refused by the server' : 'Approval failed', body: errorText(e) });
    } finally { setBusy(null); }
  };

  const verify = async () => {
    setBusy('verify'); setResult(null); setRun(null);
    try {
      const { data } = await store.endpoints.verifyPackage(p.package_id);
      setRun(data);
      store.cache.invalidate(`packages:${p.package_id}`); reload();
    } catch (e) {
      setResult({ tone: e instanceof ApiError && e.kind === 'OUTCOME_UNKNOWN' ? 'warning' : 'error', title: 'Verification run failed', body: errorText(e) });
    } finally { setBusy(null); }
  };

  const download = async () => {
    setBusy('download'); setResult(null);
    try {
      const { blob, declaredSha256 } = await store.endpoints.downloadPackage(p.package_id);
      const out = await saveVerified(blob, declaredSha256, `veritrace-package-${p.package_id}.zip`, p.package_sha256);
      setResult(out.ok
        ? { tone: 'success', title: 'Package saved as a file', body: <>SHA-256 recomputed in this browser matches the recorded package digest: <Mono value={out.sha256} label="package SHA-256" />. This is checksum agreement only and does not establish authenticity: both values come from the producer. Establish authenticity by verifying the package independently with the command below and an independently obtained trust configuration.</> }
        : { tone: 'error', title: 'Integrity mismatch — not saved', body: out.reason });
      store.cache.invalidate('packages:'); reload();
    } catch (e) { setResult({ tone: 'error', title: 'Download refused', body: errorText(e) }); }
    finally { setBusy(null); }
  };

  return (
    <div className="flex flex-col gap-4" data-package-id={p.package_id}>
      <Card title="Package">
        <Dl cols={3}>
          <KeyValue label="Package ID"><Mono value={p.package_id} label="package ID" /></KeyValue>
          <KeyValue label="Evidence"><a className="font-mono text-[12px] text-accent underline" href={href('evidence-vault', p.evidence_id)}>{p.evidence_id}</a></KeyValue>
          <KeyValue label="State"><Badge vocab={PACKAGE_STATE} value={p.state} /></KeyValue>
          <KeyValue label="Package SHA-256"><Mono value={p.package_sha256} label="package SHA-256" /></KeyValue>
          <KeyValue label="Size">{fmtBytes(p.size_bytes)}</KeyValue>
          <KeyValue label="Contents">{[p.includes_merkle && 'Merkle proof', p.includes_registry && 'Registry binding'].filter(Boolean).join(' · ') || 'Local integrity only'}</KeyValue>
          <KeyValue label="Requested by"><Mono value={p.requested_by} short label="requester" /></KeyValue>
          <KeyValue label="Approved by"><Mono value={p.approved_by} short label="approver" /></KeyValue>
          <KeyValue label="Approved / released">{fmtTime(p.approved_at)} / {fmtTime(p.released_at)}</KeyValue>
        </Dl>
        <div className="mt-3 flex flex-wrap gap-2">
          {store.can('package.approve') && p.state === 'APPROVAL_PENDING' && <Button onClick={() => void approve()} disabled={!!busy} icon={<Stamp aria-hidden="true" size={15} />}>{busy === 'approve' ? 'Approving…' : 'Approve (separation of duties)'}</Button>}
          {store.can('package.verify') ? <Button variant="primary" onClick={() => void verify()} disabled={!!busy} icon={<BadgeCheck aria-hidden="true" size={15} />}>{busy === 'verify' ? 'Verifying…' : 'Run verifier (diagnostic)'}</Button> : <NoAccess operation="package.verify" />}
          {store.can('package.release') && (p.state === 'APPROVED' || p.state === 'RELEASED') && <Button onClick={() => void download()} disabled={!!busy} icon={<Download aria-hidden="true" size={15} />}>{busy === 'download' ? 'Downloading…' : 'Download package'}</Button>}
        </div>
        <p className="mt-2 text-[12px] text-ink-3">Approval must come from a principal other than the requester; the server enforces this. The console hides no error the server returns.</p>
        <div className="mt-3" data-testid="action-result"><ActionResult result={result} /></div>
      </Card>

      {run && <RunReport run={run} />}

      <Card title="Verification runs" subtitle="Runs recorded for this package. COMPLETED means all checks were recorded, not that they passed.">
        <DataTable caption="Verification runs" rows={p.verification_runs} rowKey={(r) => r.run_id} empty="No verification run yet."
          columns={[
            { key: 'id', header: 'Run', rowHeader: true, render: (r) => <Mono value={r.run_id} short label="run ID" /> },
            { key: 'host', header: 'Host', render: (r) => <span className="text-[12px]">{r.host_kind === 'PRODUCER_HOSTED_DIAGNOSTIC' ? 'Producer-hosted diagnostic' : r.host_kind}</span> },
            { key: 'state', header: 'Run state', render: (r) => <Badge vocab={RUN_STATE} value={r.state} /> },
            { key: 'disp', header: 'Disposition', render: (r) => <HeadlinePill h={verificationHeadline(r)} context="Verification disposition" /> },
            { key: 'exit', header: 'Exit code', render: (r) => r.exit_code ?? '—', className: 'text-right' },
            { key: 'done', header: 'Completed', render: (r) => <span className="text-[12px]">{fmtTime(r.completed_at)}</span> },
          ]} />
      </Card>

      <Card title="Reproduce independently" subtitle="Recipient-side verification does not use this console or the producer.">
        <pre className="overflow-auto whitespace-pre-wrap break-all rounded bg-surface-2 p-3 font-mono text-[12px] text-ink-2">{`PYTHONPATH=src python3 -m veritrace_verify verify veritrace-package-${p.package_id}.zip --trust trust.json --profile anchored`}</pre>
        <p className="mt-2 text-[12px] text-ink-3">Exit codes: 0 VERIFIED, 1 FAILED, 2 INCONCLUSIVE, 3 trust configuration error, 4 VERIFIED_SIMULATED. Use a trust configuration obtained independently of the producer.</p>
      </Card>
    </div>
  );
}

function RunReport({ run }: { run: VerificationRun }) {
  const h = verificationHeadline(run);
  const r = run.report;
  const required = r?.checks.filter((c) => c.required) ?? [];
  const optional = r?.checks.filter((c) => !c.required) ?? [];
  return (
    <Card title="Verifier result (this run)" subtitle="Producer-hosted diagnostic run of the independent verifier. Each check is reported separately.">
      <div className="flex flex-col gap-3" data-testid="run-report">
        <div data-testid="run-headline"><HeadlinePill h={h} context="Verification disposition" /></div>
        <p className="text-[13px] text-ink-2">{h.description}</p>
        {r ? (
          <>
            <Dl cols={3}>
              <KeyValue label="Verifier">{r.verifier.name} {r.verifier.version}</KeyValue>
              <KeyValue label="Verifier source SHA-256"><Mono value={r.verifier.source_sha256} short label="verifier source SHA-256" /></KeyValue>
              <KeyValue label="Independent of producer (declared)">{r.verifier.independent_of_producer === true ? 'Yes' : r.verifier.independent_of_producer === false ? 'No' : '—'}</KeyValue>
              <KeyValue label="Profile">{r.profile}</KeyValue>
              <KeyValue label="Genuine anchoring">{r.genuine_anchoring === true ? 'Yes' : r.genuine_anchoring === false ? 'No' : 'Not reported'}</KeyValue>
              <KeyValue label="Trust configuration SHA-256"><Mono value={r.trust_configuration_sha256} short label="trust configuration SHA-256" /></KeyValue>
              <KeyValue label="Package SHA-256 (verified input)"><Mono value={r.package.sha256} short label="package SHA-256" /></KeyValue>
              <KeyValue label="Report schema">{r.schema}</KeyValue>
              <KeyValue label="Exit code">{run.exit_code ?? '—'}</KeyValue>
            </Dl>
            <ChecksTable caption={`Required checks (${required.length})`} checks={required} />
            {optional.length > 0 && <ChecksTable caption={`Optional checks (${optional.length})`} checks={optional} />}
          </>
        ) : <p className="text-[13px] text-ink-3">The run returned no report.</p>}
      </div>
    </Card>
  );
}

function ChecksTable({ caption, checks }: { caption: string; checks: VerifierCheck[] }) {
  return (
    <DataTable<VerifierCheck> caption={caption} captionVisible rows={checks} rowKey={(c) => c.id} dense
      columns={[
        { key: 'id', header: 'Check', rowHeader: true, render: (c) => <span className="font-mono text-[12px]">{c.id}</span> },
        { key: 'outcome', header: 'Outcome', render: (c) => <Badge vocab={CHECK_OUTCOME} value={c.outcome} context={c.id} /> },
        { key: 'reason', header: 'Reason', render: (c) => <span className="font-mono text-[11.5px]">{c.reason ?? '—'}</span> },
        { key: 'detail', header: 'Detail', render: (c) => <span className="text-[12px] text-ink-2">{c.detail ?? '—'}</span> },
      ]} />
  );
}
