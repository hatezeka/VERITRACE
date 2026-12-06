/**
 * DASH-09 Registry (M12; CAP-12-01..04; SM-03, SM-04, SM-05) over SYNTHETIC fixtures.
 *
 * No Registry, Compellio service, BCBCTI or chain is contacted, and no write is performed. Fixture
 * states never display as VERIFIED, ANCHORED or RESOLVED_MATCHED_EFFECT (genuine observation basis
 * required). Cryptographic representations are shown separately and never interchanged. P04.01
 * figures are cited aggregates. Simulated batching values are kept apart from actual costs and
 * latencies, which do not exist here (PD-08 open).
 */
import { useEffect, useState } from 'react';
import { ArrowLeft, BookLock } from 'lucide-react';
import { useApp } from '../app/AppContext';
import { useView } from '../app/useView';
import { href, navigate, type Route } from '../app/router';
import { ViewStates } from '../components/ViewStates';
import { Card } from '../components/ui/Card';
import { DataTable } from '../components/ui/DataTable';
import { FilterBar } from '../components/ui/FilterBar';
import { Input, Select } from '../components/ui/Input';
import { FormField } from '../components/ui/FormField';
import { Button } from '../components/ui/Button';
import { Alert } from '../components/ui/Alert';
import { SyntheticBadge } from '../components/ui/StatusBadge';
import { SimulatedActionDialog } from './SimulatedActionDialog';
import { KeyValue, TokenBadge } from '../components/forensic/Forensic';
import { GuardedStateBadge, RefusedClaimNote, SyntheticBoundary, ValueBasisChip, ViewNav } from '../components/a03/A03';
import { BATCH_STATE, COMMIT_STATE, CONTRACT_STATE, CRYPTO_REPRESENTATIONS, CRYPTO_REPRESENTATION_META, RECON_STATE, SM03_TRANSITIONS, parseToken, type CryptoRepresentation } from '../domain/a03';
import type { ChecksumEvidenceVM, MerkleBatchVM, RegistryCommitmentVM, RegistryQuery } from '../domain/a03ViewModels';
import { bytesToHex, hexToBytes, inclusionPath, merkleTreeHash, verifyInclusion } from '../domain/merkle';
import { projectAction } from '../domain/permissions';
import { A03_CAPS } from '../domain/a03Capabilities';

const SLUG = 'registry';
const LIST_KEYS = ['view', 'operation', 'tenant', 'state', 'profile', 'version', 'chain', 'from', 'to'];

export function registryQueryFromParams(p: URLSearchParams): RegistryQuery {
  const allowed = (v: string | null, list: readonly string[]) => (v && list.includes(v) ? v : '');
  const date = (v: string | null) => (v && /^\d{4}-\d{2}-\d{2}$/.test(v) && !Number.isNaN(Date.parse(v)) ? v : '');
  return {
    operation: allowed(p.get('operation'), ['CREATE', 'UPDATE']),
    tenant: (p.get('tenant') ?? '').match(/^TEN-[A-Z0-9-]{3,40}$/)?.[0] ?? '',
    state: allowed(p.get('state'), COMMIT_STATE.values),
    profile: (p.get('profile') ?? '').slice(0, 80),
    version: (p.get('version') ?? '').match(/^\d{1,4}$/)?.[0] ?? '',
    chain: (p.get('chain') ?? '').slice(0, 80),
    from: date(p.get('from')),
    to: date(p.get('to')),
  };
}
const toParams = (q: RegistryQuery, view: string): Record<string, string> => ({ view, operation: q.operation, tenant: q.tenant, state: q.state, profile: q.profile, version: q.version, chain: q.chain, from: q.from, to: q.to });

function Representations({ reps }: { reps: RegistryCommitmentVM['representations'] }) {
  return (
    <ul className="grid grid-cols-1 gap-2 lg:grid-cols-2" data-testid="representations">
      {CRYPTO_REPRESENTATIONS.map((kind) => {
        const r = reps.find((x) => x.kind === kind);
        const meta = CRYPTO_REPRESENTATION_META[kind as CryptoRepresentation];
        return (
          <li key={kind} className="flex flex-col gap-1 rounded-md border border-line px-3 py-2 text-xs" data-representation={kind} data-present={r?.value ? 'true' : 'false'}>
            <span className="flex flex-wrap items-center justify-between gap-2"><span className="font-semibold text-ink-1">{meta.label}</span>{r && <ValueBasisChip basis={r.basis} />}</span>
            <span className="text-ink-3">Input: {meta.input} · Authority: {meta.authority}</span>
            <span className="mono break-all text-ink-2">{r?.value ?? <em className="not-italic text-st-unavailable">No value — not presented as verified</em>}</span>
            {r?.value?.startsWith('syn-') && <span className="text-ink-3">Synthetic placeholder: not a digest.</span>}
            <span className="text-ink-2">{meta.claim}</span>
            {r?.note && <span className="text-ink-3">{r.note}</span>}
          </li>
        );
      })}
    </ul>
  );
}

function ChecksumEvidence() {
  const { adapter, scope, scenario } = useApp();
  const [result, reload] = useView(() => adapter.getChecksumEvidence(scope), [adapter, scope.actorId, scope.tenantId, scenario]);
  return (
    <ViewStates result={result} reload={reload} deniedCapabilities={[...A03_CAPS.registry]}>
      {(c: ChecksumEvidenceVM) => (
        <div className="flex flex-col gap-3" data-testid="checksum-evidence">
          <p className="flex flex-wrap items-center gap-2 text-xs text-ink-2">Registry checksum contract: <TokenBadge vocab={CONTRACT_STATE} value={c.contract} context="Registry checksum contract" /> <ValueBasisChip basis="CITED_PUBLISHED_EVIDENCE" /></p>
          <DataTable caption={`P04.01 checksum comparison (${c.fixtures} genuine native fixtures; cited aggregate counts)`} captionVisible dense rows={c.comparisons} rowKey={(r) => r.label} columns={[
            { key: 'l', header: 'Comparison', rowHeader: true, render: (r) => r.label },
            { key: 'm', header: 'Matched', render: (r) => <span className="tabular-nums" data-comparison={r.label}>{r.matched} / {r.of}</span> },
          ]} />
          <ul className="list-disc pl-5 text-xs text-ink-2">{c.notes.map((n) => <li key={n}>{n}</li>)}</ul>
          <p className="mono break-all text-[11px] text-ink-3">Source: {c.source.path} · SHA-256 {c.source.sha256} · baseline {c.source.baseline}</p>
          <Card title="Representations are distinct" level={3}>
            <ul className="grid grid-cols-1 gap-2 text-xs md:grid-cols-2">
              {CRYPTO_REPRESENTATIONS.map((k) => <li key={k} className="rounded-md border border-line px-3 py-2"><p className="font-semibold text-ink-1">{CRYPTO_REPRESENTATION_META[k].label}</p><p className="text-ink-3">{CRYPTO_REPRESENTATION_META[k].input} · {CRYPTO_REPRESENTATION_META[k].authority}</p><p className="text-ink-2">{CRYPTO_REPRESENTATION_META[k].claim}</p></li>)}
            </ul>
          </Card>
        </div>
      )}
    </ViewStates>
  );
}

function BatchList() {
  const { adapter, scope, scenario } = useApp();
  const [result, reload] = useView(() => adapter.listMerkleBatches(scope), [adapter, scope.actorId, scope.tenantId, scenario]);
  return (
    <ViewStates result={result} reload={reload} deniedCapabilities={[...A03_CAPS.registry]} emptyTitle="No permitted batches">
      {(list) => (
        <div className="flex flex-col gap-2">
          <p className="text-xs text-ink-2">Merkle batches (SM-03). A simulated or fixture batch is never anchored; ANCHORED requires verified exact genuine anchoring. PD-08 (gap and batch timing policies) is unresolved.</p>
          <DataTable caption="Synthetic Merkle batches" dense rows={list} rowKey={(b) => b.id} columns={[
            { key: 'id', header: 'Batch', rowHeader: true, render: (b) => <a className="mono text-accent hover:underline" href={href(SLUG, b.id, { view: 'batches' })} data-batch-link={b.id}>{b.id}</a> },
            { key: 's', header: 'State', render: (b) => <GuardedStateBadge vocab={BATCH_STATE} state={b.state} basis={b.stateBasis} context="Batch state" /> },
            { key: 'p', header: 'Policy (Engine J)', render: (b) => <span className="mono text-[11px]">{b.policy}</span> },
            { key: 'n', header: 'Leaves', render: (b) => <span className="tabular-nums">{b.leaves.length}</span> },
            { key: 'r', header: 'Declared root', render: (b) => <span className="mono text-[11px] text-ink-2">{b.declaredRoot ? `${b.declaredRoot.slice(0, 16)}…` : 'none (unsealed)'}</span> },
          ]} />
        </div>
      )}
    </ViewStates>
  );
}

type Recompute = { state: 'running' } | { state: 'done'; root: string; matches: boolean | null; proof: { leaf: number; path: string[]; valid: boolean } | null } | { state: 'failed'; message: string };

function BatchDetail({ b }: { b: MerkleBatchVM }) {
  const [rc, setRc] = useState<Recompute>({ state: 'running' });
  const [leaf, setLeaf] = useState(0);
  useEffect(() => {
    let live = true;
    (async () => {
      try {
        const leaves = b.leaves.map((l) => hexToBytes(l.hM));
        const root = await merkleTreeHash(leaves);
        let proof = null;
        if (leaves.length > 0 && b.declaredRoot) {
          const path = await inclusionPath(leaf, leaves);
          const valid = await verifyInclusion(leaf, leaves.length, leaves[leaf]!, path, hexToBytes(b.declaredRoot));
          proof = { leaf, path: path.map(bytesToHex), valid };
        }
        if (live) setRc({ state: 'done', root: bytesToHex(root), matches: b.declaredRoot ? bytesToHex(root) === b.declaredRoot : null, proof });
      } catch (e) {
        if (live) setRc({ state: 'failed', message: e instanceof Error ? e.message : 'Recomputation failed' });
      }
    })();
    return () => {
      live = false;
    };
  }, [b, leaf]);
  const st = parseToken(BATCH_STATE, b.state).value;
  return (
    <div className="flex flex-col gap-3" data-batch={b.id}>
      <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-xs sm:grid-cols-2 lg:grid-cols-4">
        <KeyValue label="State (SM-03)"><GuardedStateBadge vocab={BATCH_STATE} state={b.state} basis={b.stateBasis} context="Batch state" /></KeyValue>
        <KeyValue label="Basis"><ValueBasisChip basis={b.stateBasis} /></KeyValue>
        <KeyValue label="Policy (Engine J)"><span className="mono">{b.policy}</span></KeyValue>
        <KeyValue label="Sealed at">{b.sealedAt ?? 'not sealed'}</KeyValue>
        <KeyValue label="Tenant"><span className="mono">{b.tenantId}</span></KeyValue>
        <KeyValue label="Allowed next states">{st ? (SM03_TRANSITIONS[st]!.length ? SM03_TRANSITIONS[st]!.join(', ') : 'terminal') : '—'}</KeyValue>
      </dl>
      <RefusedClaimNote state={b.state} basis={b.stateBasis} />
      <Card title="RFC 9162 root recomputation (in this browser, over synthetic leaves)" level={3}>
        <div className="flex flex-col gap-2 text-xs" data-testid="merkle-recompute" data-recompute={rc.state === 'done' ? (rc.matches === null ? 'NO_DECLARED_ROOT' : rc.matches ? 'MATCH' : 'MISMATCH') : rc.state.toUpperCase()}>
          <p className="text-ink-2">Leaf hash = SHA-256(0x00 ‖ input); node = SHA-256(0x01 ‖ left ‖ right). <ValueBasisChip basis="BROWSER_COMPUTED" /> This demonstrates membership arithmetic only. It is not an anchoring or chain result.</p>
          <p className="text-ink-2">Declared root (fixture): <span className="mono break-all">{b.declaredRoot ?? 'none — batch not sealed'}</span></p>
          {rc.state === 'running' && <p className="text-ink-3">Computing…</p>}
          {rc.state === 'failed' && <p className="text-st-invalid">{rc.message}</p>}
          {rc.state === 'done' && (
            <>
              <p className="text-ink-2">Recomputed root: <span className="mono break-all" data-testid="recomputed-root">{rc.root}</span></p>
              <p className={rc.matches === false ? 'font-semibold text-st-invalid' : 'font-semibold text-ink-1'}>
                {rc.matches === null ? 'No declared root to compare (unsealed batch).' : rc.matches ? 'Recomputed root matches the declared fixture root (synthetic leaves only).' : 'MISMATCH: the leaves do not reproduce the declared root. The batch cannot support membership claims.'}
              </p>
              {rc.proof && (
                <div className="flex flex-col gap-1">
                  <FormField label="Inclusion proof for leaf">
                    <Select value={String(leaf)} onChange={(e) => setLeaf(Number(e.target.value))} options={b.leaves.map((l) => ({ value: String(l.index), label: `#${l.index}` }))} />
                  </FormField>
                  <p className="text-ink-2" data-testid="inclusion-proof" data-valid={rc.proof.valid ? 'true' : 'false'}>Audit path ({rc.proof.path.length} node(s)) verified against the declared root: <strong>{rc.proof.valid ? 'valid' : 'not valid'}</strong>.</p>
                  <ol className="mono list-decimal break-all pl-5 text-[11px] text-ink-3">{rc.proof.path.map((p) => <li key={p}>{p}</li>)}</ol>
                </div>
              )}
            </>
          )}
        </div>
      </Card>
      <DataTable caption="Leaves (synthetic inputs standing in for H_M)" captionVisible dense rows={b.leaves} rowKey={(l) => String(l.index)} columns={[
        { key: 'i', header: '#', rowHeader: true, render: (l) => l.index },
        { key: 'r', header: 'Reference', render: (l) => <span className="text-ink-2">{l.ref}</span> },
        { key: 'h', header: 'Leaf input (hex)', render: (l) => <span className="mono break-all text-[11px] text-ink-2">{l.hM}</span> },
      ]} />
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <Card title="Simulated batching values" subtitle="Arbitrary units — never actual cost or latency" level={3}>
          {b.simulation.length === 0 ? <p className="text-xs text-ink-3">No simulated values for this batch.</p> : (
            <ul className="flex flex-col gap-1 text-xs" data-testid="simulated-metrics">{b.simulation.map((s) => <li key={s.metric} className="flex flex-wrap items-center gap-2"><ValueBasisChip basis="SIMULATED" /><span className="text-ink-2">{s.metric}: <span className="tabular-nums">{s.value}</span> {s.unit}</span></li>)}</ul>
          )}
        </Card>
        <Card title="Actual transaction costs and latencies" level={3}>
          <ul className="flex flex-col gap-1 text-xs" data-testid="actual-metrics">{b.actual.map((a) => <li key={a.metric} className="flex flex-wrap items-center gap-2"><ValueBasisChip basis="NOT_AVAILABLE" /><span className="text-ink-2">{a.metric}: <strong>not available</strong> — {a.reason}</span></li>)}</ul>
        </Card>
      </div>
      <ul className="list-disc pl-5 text-xs text-ink-2">{b.notes.map((n) => <li key={n}>{n}</li>)}</ul>
      <Card title="State history" level={3}>
        <ol className="flex flex-col gap-1 text-xs">{b.history.map((h, i) => <li key={i} className="flex flex-wrap gap-2 border-l-2 border-line pl-2"><span className="text-ink-3">{h.at}</span><span className="text-ink-2">{h.from ?? '∅'} → {h.to}</span><span className="text-ink-1">{h.reason}</span></li>)}</ol>
      </Card>
    </div>
  );
}

function CommitmentDetail({ r }: { r: RegistryCommitmentVM }) {
  const { scope } = useApp();
  const [requesting, setRequesting] = useState(false);
  const req = projectAction(scope.actorId, 'CAP-12-01', 'request');
  const state = parseToken(COMMIT_STATE, r.state).value;
  const distinction = state === 'REJECTED' ? 'Known rejection' : state === 'INVALID' ? 'Conflicting effect' : state === 'BLOCKED' ? 'Unresolved protocol / dependency' : state === 'AMBIGUOUS' ? 'Unknown effect (ambiguous)' : null;
  return (
    <div className="flex flex-col gap-3" data-commitment={r.id}>
      <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-xs sm:grid-cols-2 lg:grid-cols-4">
        <KeyValue label="State (SM-04)"><GuardedStateBadge vocab={COMMIT_STATE} state={r.state} basis={r.stateBasis} context="Commitment state" /></KeyValue>
        <KeyValue label="Outcome class">{distinction ? <span className="font-semibold text-ink-1" data-testid="outcome-class">{distinction}</span> : '—'}</KeyValue>
        <KeyValue label="Operation">{r.operation}{r.expectedPriorVersion !== null ? ` (expected prior v${r.expectedPriorVersion})` : ''}</KeyValue>
        <KeyValue label="Subject"><a className="mono text-accent hover:underline" href={href('evidence-vault', r.subject.id, { v: String(r.subject.version) })}>{r.subject.id}@{r.subject.version}</a></KeyValue>
        <KeyValue label="Payload scope">{r.payloadScope}</KeyValue>
        <KeyValue label="Profile"><span className="mono">{r.profile}</span></KeyValue>
        <KeyValue label="Chain"><span className="mono">{r.chain}</span></KeyValue>
        <KeyValue label="Batch">{r.batchId ? <a className="mono text-accent hover:underline" href={href(SLUG, r.batchId, { view: 'batches' })}>{r.batchId}</a> : '—'}</KeyValue>
      </dl>
      <RefusedClaimNote state={r.state} basis={r.stateBasis} />
      {state === null && <Alert tone="warning" title="Unrecognised commitment state">The supplied state is not an SM-04 value. Nothing is inferred.</Alert>}
      {r.blockers.length > 0 && <Alert tone="warning" title="Blockers"><ul className="list-disc pl-5">{r.blockers.map((b) => <li key={b}>{b}</li>)}</ul></Alert>}
      <Card title="Cryptographic representations (distinct; never interchangeable)" level={3}><Representations reps={r.representations} /></Card>
      <Card title="TAR versions (historical results preserved)" level={3}>
        {r.tarVersions.length === 0 ? <p className="text-xs text-ink-3" data-testid="no-tar">No TAR version exists for this intent. Nothing is presented as committed.</p> : (
          <ul className="flex flex-col gap-1.5" data-testid="tar-versions">
            {r.tarVersions.map((t) => (
              <li key={t.version} className="flex flex-col gap-1 rounded-md border border-line px-3 py-1.5 text-xs" data-tar-version={t.version} data-current={t.current ? 'true' : 'false'}>
                <span className="flex flex-wrap items-center gap-2">
                  <span className="mono text-ink-1">v{t.version}</span>
                  <span className={t.current ? 'font-semibold text-ink-1' : 'text-ink-3'}>{t.current ? 'Current' : 'Historical prior result'}</span>
                  <GuardedStateBadge vocab={COMMIT_STATE} state={t.state} basis={t.basis} context="TAR version state" />
                  <ValueBasisChip basis={t.basis} />
                  <span className="text-ink-3">observed {t.observedAt ?? 'never'}</span>
                </span>
                <RefusedClaimNote state={t.state} basis={t.basis} />
                <span className="text-ink-2">{t.note}</span>
              </li>
            ))}
          </ul>
        )}
      </Card>
      <Card title="Observations" level={3}>
        {r.observations.length === 0 ? <p className="text-xs text-ink-3">No observation recorded. Intent is shown even while remote status is pending.</p> : (
          <ol className="flex flex-col gap-1 text-xs">{r.observations.map((o, i) => <li key={i} className="flex flex-wrap items-center gap-2 border-l-2 border-line pl-2"><span className="text-ink-3">{o.at}</span><span className="font-semibold text-ink-2">{o.kind}</span><span className="text-ink-1">{o.result}</span><ValueBasisChip basis={o.basis} /></li>)}</ol>
        )}
      </Card>
      {r.reconciliation && (
        <Card title="Reconciliation (SM-05)" level={3}>
          <p className="flex flex-wrap items-center gap-2 text-xs"><GuardedStateBadge vocab={RECON_STATE} state={r.reconciliation.state} basis={r.stateBasis} context="Reconciliation" /> <span className="text-ink-2">{r.reconciliation.note}</span></p>
          <ol className="mt-1 flex flex-col gap-1 text-xs">{r.reconciliation.history.map((h, i) => <li key={i} className="text-ink-3">{h.at} · {String(h.state)} · {h.note}</li>)}</ol>
        </Card>
      )}
      <Card title="Requests (simulated; no Registry write)" level={3}>
        <p className="mb-2 text-xs text-ink-2">Writes require an approved profile, a shared writer guard and a genuine contract. This prototype performs none and contacts no Registry.</p>
        <Button size="sm" disabledReason={req.allowed ? undefined : req.reason} onClick={() => setRequesting(true)}>Request commitment work (simulated)</Button>
        {requesting && <SimulatedActionDialog open onClose={() => setRequesting(false)} title="Request commitment work (simulated)" capabilityId="CAP-12-01" operation="request" targetId={r.id} askExpiry={false} />}
      </Card>
    </div>
  );
}

function CommitmentList({ route }: { route: Route }) {
  const { adapter, scope, scenario } = useApp();
  const query = registryQueryFromParams(route.params);
  const [result, reload] = useView(() => adapter.listRegistryCommitments(scope, query), [adapter, scope.actorId, scope.tenantId, scenario, JSON.stringify(query)]);
  const update = (patch: Partial<RegistryQuery>) => navigate(href(SLUG, null, toParams({ ...query, ...patch }, 'commitments')), { replace: true });
  const active = Object.entries(toParams(query, 'commitments')).filter(([k, v]) => k !== 'view' && v).length;
  return (
    <div className="flex flex-col gap-3">
      <FilterBar label="Registry filters" activeCount={active} onReset={() => navigate(href(SLUG), { replace: true })} summary={result.state === 'ready' || result.state === 'partial' ? `${result.data.length} intents match` : undefined}>
        <div className="w-full sm:w-36"><FormField label="Operation"><Select value={query.operation} onChange={(e) => update({ operation: e.target.value })} options={[{ value: '', label: 'Any' }, { value: 'CREATE', label: 'Create' }, { value: 'UPDATE', label: 'Update' }]} /></FormField></div>
        <div className="w-full sm:w-40"><FormField label="Tenant"><Select value={query.tenant} onChange={(e) => update({ tenant: e.target.value })} options={[{ value: '', label: 'Visible tenants' }, { value: 'TEN-SYN-ALPHA', label: 'TEN-SYN-ALPHA' }, { value: 'TEN-SYN-BRAVO', label: 'TEN-SYN-BRAVO' }]} /></FormField></div>
        <div className="w-full sm:w-40"><FormField label="State (SM-04)"><Select value={query.state} onChange={(e) => update({ state: e.target.value })} options={[{ value: '', label: 'Any' }, ...COMMIT_STATE.values.map((s) => ({ value: s, label: COMMIT_STATE.meta[s].label }))]} /></FormField></div>
        <div className="w-full sm:w-52"><FormField label="Profile"><Select value={query.profile} onChange={(e) => update({ profile: e.target.value })} options={[{ value: '', label: 'Any' }, { value: 'veritrace-evidence-v1 (proposed)', label: 'veritrace-evidence-v1 (proposed)' }]} /></FormField></div>
        <div className="w-full sm:w-28"><FormField label="TAR version"><Input inputMode="numeric" value={query.version} onChange={(e) => update({ version: e.target.value.replace(/\D/g, '').slice(0, 4) })} /></FormField></div>
        <div className="w-full sm:w-52"><FormField label="Chain"><Select value={query.chain} onChange={(e) => update({ chain: e.target.value })} options={[{ value: '', label: 'Any' }, { value: 'syn-chain-placeholder (no network)', label: 'syn-chain-placeholder (no network)' }]} /></FormField></div>
        <div className="w-full sm:w-36"><FormField label="Updated from"><Input type="date" value={query.from} onChange={(e) => update({ from: e.target.value })} /></FormField></div>
        <div className="w-full sm:w-36"><FormField label="Updated to"><Input type="date" value={query.to} onChange={(e) => update({ to: e.target.value })} /></FormField></div>
      </FilterBar>
      <ViewStates result={result} reload={reload} deniedCapabilities={[...A03_CAPS.registry]} emptyTitle="No permitted commitments" emptyBody={<p>No permitted commitment or eligible intent in this scope.</p>} loadingLines={8}>
        {(list) => list.length === 0 ? <p className="rounded-lg border border-line p-4 text-center text-sm text-ink-2" data-state="no-match">No commitment intents match the current filters.</p> : (
          <DataTable caption="Synthetic Registry commitment intents" dense rows={list} rowKey={(r) => r.id} initialSort={{ key: 'u', dir: 'desc' }} columns={[
            { key: 'id', header: 'Intent', rowHeader: true, sortValue: (r) => r.id, render: (r) => <a className="mono text-accent hover:underline" href={href(SLUG, r.id, toParams(query, 'commitments'))} data-commitment-link={r.id}>{r.id}</a> },
            { key: 's', header: 'State', render: (r) => <GuardedStateBadge vocab={COMMIT_STATE} state={r.state} basis={r.stateBasis} context="Commitment state" /> },
            { key: 'o', header: 'Operation', render: (r) => r.operation },
            { key: 'sub', header: 'Subject', render: (r) => <span className="mono text-[11px]">{r.subject.id}@{r.subject.version}</span> },
            { key: 't', header: 'Tenant', render: (r) => <span className="mono text-[11px]">{r.tenantId}</span> },
            { key: 'v', header: 'TAR versions', render: (r) => <span className="text-xs text-ink-2">{r.tarVersions.length ? r.tarVersions.map((t) => `v${t.version}`).join(', ') : 'none'}</span> },
            { key: 'u', header: 'Updated', sortValue: (r) => r.updatedAt, render: (r) => <span className="whitespace-nowrap text-ink-2">{r.updatedAt}</span> },
          ]} />
        )}
      </ViewStates>
    </div>
  );
}

function RegistryDetail({ id, route }: { id: string; route: Route }) {
  const { adapter, scope, scenario } = useApp();
  const isBatch = id.startsWith('BAT-');
  const [result, reload] = useView<RegistryCommitmentVM | MerkleBatchVM>(() => (isBatch ? adapter.getMerkleBatch(scope, id) : adapter.getRegistryCommitment(scope, id)), [adapter, scope.actorId, scope.tenantId, scenario, id]);
  const listParams = Object.fromEntries([...route.params.entries()].filter(([k]) => LIST_KEYS.includes(k)));
  return (
    <div className="flex flex-col gap-3">
      <a href={href(SLUG, null, { ...listParams, view: isBatch ? 'batches' : listParams.view ?? 'commitments' })} className="inline-flex items-center gap-1 self-start text-xs text-accent hover:underline"><ArrowLeft aria-hidden="true" size={13} /> Back to Registry (filters preserved)</a>
      <ViewStates result={result} reload={reload} deniedCapabilities={[...A03_CAPS.registry]} loadingLines={10}>
        {(d) => (
          <Card title={<span className="flex flex-wrap items-center gap-2"><BookLock aria-hidden="true" size={15} />{isBatch ? `Merkle batch ${d.id}` : `Commitment intent ${d.id}`} <SyntheticBadge /></span>}>
            {isBatch ? <BatchDetail b={d as MerkleBatchVM} /> : <CommitmentDetail r={d as RegistryCommitmentVM} />}
          </Card>
        )}
      </ViewStates>
    </div>
  );
}

export function RegistrySection({ route }: { route: Route }) {
  if (route.detail) return <RegistryDetail id={route.detail} route={route} />;
  const v = route.params.get('view');
  const view = v === 'batches' || v === 'representations' ? v : 'commitments';
  return (
    <div className="flex flex-col gap-3">
      <SyntheticBoundary>No Registry, Compellio service, BCBCTI or blockchain network is contacted and no write is performed. Transaction and TAR references are placeholders. Fixture or simulated states are never displayed as verified or anchored.</SyntheticBoundary>
      <ViewNav label="Registry views" active={view} items={[
        { id: 'commitments', label: 'Commitment intents', to: href(SLUG) },
        { id: 'batches', label: 'Merkle batches', to: href(SLUG, null, { view: 'batches' }) },
        { id: 'representations', label: 'Checksum representations', to: href(SLUG, null, { view: 'representations' }) },
      ]} />
      {view === 'commitments' && <CommitmentList route={route} />}
      {view === 'batches' && <BatchList />}
      {view === 'representations' && <ChecksumEvidence />}
    </div>
  );
}
