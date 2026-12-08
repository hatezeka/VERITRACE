/**
 * Digital Forensics — nested Evidence Vault view (decision AD-F03-01). MEC05 IF-11, CAP-09-01/02 (laboratory).
 *
 * Examinations are NOT incident cases: they never appear under DASH-05 and are never labelled as cases. Findings are
 * examiner assertions and never take the verified tone. COMPLETED or FAILED reads "pending independent review"
 * until an independent reviewer marks the examination REVIEWED. Every action is re-authorized by the server; the
 * console hides an action only when the principal lacks its server-issued operation.
 */
import { useMemo, useRef, useState, type ChangeEvent, type ReactNode } from 'react';
import { ArrowLeft, Download, FilePlus2, FlaskConical, Play, RefreshCw, Send, UserPlus } from 'lucide-react';
import { href } from '../../app/router';
import { AD_F03_01, inventoryFor } from '../domain/inventory';
import {
  EXAMINATION_STATUS, OBSERVATION_OUTCOME, REPRODUCTION, RUN_STATUS, TRANSITIONS, examinationPendingReview, findingPresentation, mec05ErrorView,
  parseSupportingRefs, transitionNoteProblem, transitionOperation,
} from '../domain/mec05';
import { AUDIT_OUTCOME } from '../domain/vocabulary';
import {
  ActionResult, Badge, Button, Dl, LiveView, Mono, NoAccess, SectionHeader, fmtBytes, fmtTime, saveVerified, useLive, useStore,
} from '../ui/core';
import { ApiError } from '../api/client';
import type { Examination, ExaminationListItem, Finding, HistoryEntry, RunDetail } from '../api/mec05';
import { Card } from '../../components/ui/Card';
import { DataTable } from '../../components/ui/DataTable';
import { Input, Select, Textarea } from '../../components/ui/Input';
import { FormField } from '../../components/ui/FormField';
import { Alert } from '../../components/ui/Alert';
import { Tabs } from '../../components/ui/Tabs';
import { KeyValue, TonePill } from '../../components/forensic/Forensic';

const INV = inventoryFor('DASH-02');
type Result = { tone: 'success' | 'error' | 'warning' | 'info'; title: string; body: ReactNode } | null;
const newKey = () => (crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-${Math.random().toString(16).slice(2)}`);

export const FORENSICS_VIEW = 'examinations';
export const forensicsHref = (eid?: string, tab?: string) => href('evidence-vault', eid ?? null, { view: FORENSICS_VIEW, ...(tab ? { tab } : {}) });

/** Turns an action error into the presentation required by C4/C8 (403 and 404 identical; 422 reason + witness). */
export function errorResult(e: unknown): Result {
  if (e instanceof ApiError && e.kind === 'ABORTED') return null;
  const v = mec05ErrorView(e);
  return {
    tone: v.tone, title: v.title,
    body: (
      <>
        <span>{v.body}</span>
        {v.detail && (
          <span className="mt-1 block" data-testid="rejection-detail">
            {v.detail.reason && <span className="block">Engine G reason: <span className="font-mono">{v.detail.reason}</span></span>}
            {v.detail.witness.length > 0
              ? <span className="block">Witness path ({v.detail.witness.length} element{v.detail.witness.length === 1 ? '' : 's'}): <ol className="ml-5 list-decimal">{v.detail.witness.map((w, i) => <li key={`${i}:${w}`} className="font-mono text-[12px]">{w}</li>)}</ol></span>
              : <span className="block text-[12px]">No witness path was returned for this rejection.</span>}
          </span>
        )}
      </>
    ),
  };
}

export function ForensicsSubnav({ active }: { active: 'evidence' | 'examinations' }) {
  return (
    <nav aria-label="Evidence Vault views" className="flex flex-wrap gap-1 border-b border-line" data-testid="vault-subnav">
      <a href={href('evidence-vault')} aria-current={active === 'evidence' ? 'page' : undefined}
        className={`rounded-t px-3 py-1.5 text-[13px] ${active === 'evidence' ? 'border-b-2 border-accent text-ink-1' : 'text-ink-3 hover:text-ink-1'}`}>Evidence</a>
      <a href={forensicsHref()} aria-current={active === 'examinations' ? 'page' : undefined}
        className={`rounded-t px-3 py-1.5 text-[13px] ${active === 'examinations' ? 'border-b-2 border-accent text-ink-1' : 'text-ink-3 hover:text-ink-1'}`}>Digital Forensics (examinations)</a>
    </nav>
  );
}

function PlacementNote() {
  return (
    <p className="text-[12px] text-ink-3" data-testid="placement-note">
      <FlaskConical aria-hidden="true" size={12} className="mr-1 inline" />
      {AD_F03_01} Supporting capabilities: {INV.supporting?.map((c) => `${c.id} (${c.status === 'PARTIAL' ? 'partial' : c.status.toLowerCase()})`).join(', ')}.
    </p>
  );
}

// ------------------------------------------------------------------ list + create
export function ForensicsLive({ detail, params }: { detail: string | null; params: URLSearchParams }) {
  return detail ? <ExaminationView id={detail} tab={params.get('tab') ?? 'overview'} /> : <ExaminationList />;
}

function ExaminationList() {
  const store = useStore();
  const canRead = store.can('forensic.read');
  const load = useLive(canRead ? 'forensic:list' : null, (signal) => store.endpoints.listExaminations({ signal }));
  return (
    <div className="flex flex-col gap-4">
      <SectionHeader inv={INV}><ForensicsSubnav active="examinations" /><PlacementNote /></SectionHeader>
      {store.can('forensic.prepare') && <CreateExamination onCreated={() => load.reload()} />}
      {!canRead ? <NoAccess operation="forensic.read" /> : (
        <LiveView uniformDenial load={load} what="forensic examinations" empty={(x) => x.length === 0}>
          {(items) => (
            <Card title="Forensic examinations" subtitle={`${items.length} examination(s) visible to you (maximum 200). Examiners see their assigned examinations; review and audit roles see the tenant.`}>
              <DataTable<ExaminationListItem> caption="Forensic examinations" rows={items} rowKey={(x) => x.examination_id} initialSort={{ key: 'created', dir: 'desc' }}
                columns={[
                  { key: 'id', header: 'Examination', rowHeader: true, render: (x) => <a className="font-mono text-[12px] text-accent hover:underline" href={forensicsHref(x.examination_id)}>{x.examination_id.slice(0, 8)}…<span className="sr-only"> open examination {x.title}</span></a> },
                  { key: 'title', header: 'Title', render: (x) => <span className="break-words">{x.title}</span>, sortValue: (x) => x.title },
                  { key: 'status', header: 'Status', render: (x) => <Badge vocab={EXAMINATION_STATUS} value={x.status} context="Examination status" /> },
                  { key: 'rev', header: 'Revision', render: (x) => <span className="tabular-nums">{x.revision}</span>, sortValue: (x) => x.revision },
                  { key: 'ev', header: 'Evidence', render: (x) => <span className="tabular-nums">{x.evidence_count}</span>, sortValue: (x) => x.evidence_count },
                  { key: 'runs', header: 'Runs', render: (x) => <span className="tabular-nums">{x.run_count}</span>, sortValue: (x) => x.run_count },
                  { key: 'created', header: 'Created', render: (x) => <span className="whitespace-nowrap text-[12px]">{fmtTime(x.created_at)}</span>, sortValue: (x) => x.created_at },
                ]} />
            </Card>
          )}
        </LiveView>
      )}
    </div>
  );
}

function CreateExamination({ onCreated }: { onCreated: () => void }) {
  const store = useStore();
  const [title, setTitle] = useState('');
  const [purpose, setPurpose] = useState('');
  // One key per form instance; kept on retry so a lost response is answered as a replay, not a duplicate.
  const [key, setKey] = useState(newKey);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<Result>(null);
  const submit = async () => {
    setBusy(true); setResult(null);
    try {
      const { status, data } = await store.endpoints.createExamination({ title: title.trim(), purpose: purpose.trim() }, key);
      setResult({
        tone: 'info', title: data.replayed ? 'Replay — existing examination returned (HTTP 200)' : 'Examination registered (HTTP 201)',
        body: <>Examination <a className="font-mono text-accent underline" href={forensicsHref(data.examination_id)}>{data.examination_id}</a> is <strong>{data.status}</strong>; you are its first assigned examiner. HTTP {status}.{data.replayed ? ' No new examination was created.' : ''}</>,
      });
      onCreated();
    } catch (e) {
      if (e instanceof ApiError && e.kind === 'CONFLICT') {
        setResult({ tone: 'warning', title: 'Idempotency key already used (HTTP 409)', body: <>This form’s key <Mono value={key} short label="idempotency key" /> was used for a different request. Nothing was created. Start a new form to register a different examination.</> });
      } else if (e instanceof ApiError && e.kind === 'OUTCOME_UNKNOWN') {
        setResult({ tone: 'warning', title: 'Outcome unknown', body: <>The request failed in transit. Submit again unchanged: the same key <Mono value={key} short label="idempotency key" /> makes the server return the existing examination instead of a duplicate.</> });
      } else setResult(errorResult(e));
    } finally { setBusy(false); }
  };
  return (
    <Card title="Register a forensic examination" subtitle="A controlled, read-only examination with immutable inputs and reproducible runs. It is not an incident case.">
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <FormField label="Title" required><Input value={title} onChange={(e) => setTitle(e.target.value)} maxLength={200} disabled={busy} /></FormField>
        <FormField label="Purpose" required hint="Why the examination is authorized."><Input value={purpose} onChange={(e) => setPurpose(e.target.value)} maxLength={500} disabled={busy} /></FormField>
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-3">
        <Button variant="primary" icon={<FilePlus2 aria-hidden="true" size={15} />} disabled={busy || title.trim().length < 3 || purpose.trim().length < 3} onClick={() => void submit()}>{busy ? 'Registering…' : 'Register examination'}</Button>
        <Button variant="ghost" onClick={() => { setTitle(''); setPurpose(''); setKey(newKey()); setResult(null); }}>New form</Button>
        <span className="text-[12px] text-ink-3">Idempotency key: <Mono value={key} short label="idempotency key" /></span>
      </div>
      <div className="mt-3" data-testid="exam-create-result"><ActionResult result={result} /></div>
    </Card>
  );
}

// ------------------------------------------------------------------ detail
function ExaminationView({ id, tab }: { id: string; tab: string }) {
  const store = useStore();
  const load = useLive(`forensic:${id}`, (signal) => store.endpoints.examination(id, { signal }), { cache: false });
  return (
    <div className="flex flex-col gap-4">
      <SectionHeader inv={INV}>
        <ForensicsSubnav active="examinations" />
        <a href={forensicsHref()} className="inline-flex w-fit items-center gap-1 text-[13px] text-accent hover:underline"><ArrowLeft aria-hidden="true" size={14} /> Examinations</a>
      </SectionHeader>
      <LiveView uniformDenial load={load} what="This examination" lines={8}>{(ex) => <ExaminationBody ex={ex} tab={tab} reload={load.reload} />}</LiveView>
    </div>
  );
}

function ExaminationBody({ ex, tab, reload }: { ex: Examination; tab: string; reload: () => void }) {
  const pending = examinationPendingReview(ex.status);
  const setTab = (t: string) => { window.location.hash = forensicsHref(ex.examination_id, t).slice(1); };
  return (
    <>
      <Card title={ex.title}>
        <div className="flex flex-col gap-3">
          <p className="text-[12px] text-ink-3">Examination <Mono value={ex.examination_id} label="examination id" /></p>
          <div className="flex flex-wrap items-center gap-2" data-testid="exam-status">
            <Badge vocab={EXAMINATION_STATUS} value={ex.status} context="Examination status" />
            <span className="text-[12px] text-ink-3">Revision <span className="font-mono" data-testid="exam-revision">{ex.revision}</span></span>
            {pending && <TonePill tone="pending" label="Pending independent review" testValue="PENDING_REVIEW" />}
          </div>
          <Dl cols={3}>
            <KeyValue label="Purpose">{ex.purpose}</KeyValue>
            <KeyValue label="Created">{fmtTime(ex.created_at)}</KeyValue>
            <KeyValue label="Created by"><Mono value={ex.created_by} short label="creator" /></KeyValue>
          </Dl>
          <Alert tone="info" title="What this examination record is">{ex.disclaimer} It is not an incident case and is not linked to incident management (P25).</Alert>
        </div>
      </Card>
      <Tabs label="Examination views" value={tab} onChange={setTab} items={[
        { id: 'overview', label: 'Scope and lifecycle', content: <Overview ex={ex} reload={reload} /> },
        { id: 'runs', label: `Runs (${ex.runs.length})`, content: <Runs ex={ex} reload={reload} /> },
        { id: 'findings', label: `Findings (${ex.findings.length})`, content: <Findings ex={ex} reload={reload} /> },
        { id: 'derived', label: `Derived (${ex.derived_artifacts.length})`, content: <DerivedArtifacts ex={ex} reload={reload} /> },
        { id: 'timeline', label: 'Timeline', content: <TimelinePanel ex={ex} reload={reload} /> },
        { id: 'history', label: 'Export and history', content: <ExportHistory ex={ex} /> },
      ]} />
    </>
  );
}

function Overview({ ex, reload }: { ex: Examination; reload: () => void }) {
  const store = useStore();
  const [user, setUser] = useState('');
  const [evidenceId, setEvidenceId] = useState('');
  const [to, setTo] = useState('');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<Result>(null);
  const options = TRANSITIONS[ex.status] ?? [];
  const run = async (what: string, f: () => Promise<unknown>, ok: string, staleOnConflict = false) => {
    setBusy(true); setResult(null);
    try { await f(); setResult({ tone: 'info', title: ok, body: what }); reload(); } catch (e) {
      const r = errorResult(e);
      // Only a transition carries expected_revision, so only there does 409 mean "changed by someone else".
      if (r && staleOnConflict && e instanceof ApiError && e.kind === 'CONFLICT') r.title = 'Changed by someone else (HTTP 409)';
      setResult(r);
      if (e instanceof ApiError && e.kind === 'CONFLICT') reload();
    } finally { setBusy(false); }
  };
  const noteErr = to ? transitionNoteProblem(note) : null;
  const evErr = evidenceId && !/^[0-9a-f-]{36}$/i.test(evidenceId.trim()) ? 'Enter an evidence UUID.' : null;
  return (
    <div className="flex flex-col gap-4">
      <div data-testid="overview-result"><ActionResult result={result} /></div>
      <Card title="Assigned examiners" subtitle="Assigned examiners prepare runs, findings and derived artifacts. The server refuses revoking the last examiner.">
        <DataTable caption="Examiner assignments" rows={ex.assignments} rowKey={(a) => `${a.principal_id}:${a.assigned_at}`}
          columns={[
            { key: 'u', header: 'Examiner', rowHeader: true, render: (a) => a.username },
            { key: 'a', header: 'Active', render: (a) => (a.active ? 'Active' : 'Revoked') },
            { key: 'at', header: 'Assigned', render: (a) => fmtTime(a.assigned_at) },
            { key: 'rv', header: 'Revoked', render: (a) => fmtTime(a.revoked_at) },
            { key: 'x', header: 'Action', render: (a) => (a.active && store.can('forensic.prepare')
              ? <Button size="sm" variant="ghost" disabled={busy} onClick={() => void run(`${a.username} revoked.`, () => store.endpoints.assignExaminer(ex.examination_id, a.username, true), 'Examiner revoked')}>Revoke<span className="sr-only"> {a.username}</span></Button> : null) },
          ]} />
        {store.can('forensic.prepare') && (
          <div className="mt-3 flex flex-wrap items-end gap-2">
            <FormField label="Assign examiner (username)"><Input value={user} onChange={(e) => setUser(e.target.value)} maxLength={128} /></FormField>
            <Button icon={<UserPlus aria-hidden="true" size={14} />} disabled={busy || !user.trim()} onClick={() => void run(`${user} assigned.`, () => store.endpoints.assignExaminer(ex.examination_id, user.trim(), false), 'Examiner assigned')}>Assign</Button>
          </div>
        )}
      </Card>
      <Card title="Evidence scope (digests fixed at association)" subtitle="Each item is associated at its exact version; its SHA-256 is fixed when it is added and the examination reads it read-only.">
        <DataTable caption="Evidence scope" rows={ex.evidence_scope} rowKey={(s) => `${s.evidence_id}:${s.version}`} empty="No evidence associated yet."
          columns={[
            { key: 'e', header: 'Evidence', rowHeader: true, render: (s) => <a className="font-mono text-[12px] text-accent underline" href={href('evidence-vault', s.evidence_id)}>{s.evidence_id.slice(0, 8)}…</a> },
            { key: 'v', header: 'Version', render: (s) => s.version },
            { key: 'd', header: 'SHA-256 fixed at association', render: (s) => <Mono value={s.sha256_fixed} short label="fixed SHA-256" /> },
            { key: 't', header: 'Added', render: (s) => fmtTime(s.added_at) },
          ]} />
        {store.can('forensic.prepare') && (
          <div className="mt-3 flex flex-wrap items-end gap-2">
            <FormField label="Add evidence (evidence id)" error={evErr}><Input value={evidenceId} onChange={(e) => setEvidenceId(e.target.value)} maxLength={36} /></FormField>
            <Button disabled={busy || !evidenceId || !!evErr} onClick={() => void run('The exact version and its SHA-256 are now fixed in scope.', () => store.endpoints.addExaminationEvidence(ex.examination_id, evidenceId.trim().toLowerCase()), 'Evidence added to scope')}>Add to scope</Button>
          </div>
        )}
      </Card>
      <Card title="Lifecycle" subtitle="Transitions always send the displayed revision. A stale revision is refused (409): reload and decide again; nothing is retried automatically.">
        <ol className="flex flex-col gap-1 text-[13px]" aria-label="Lifecycle history" data-testid="lifecycle">
          {ex.lifecycle_history.map((h) => (
            <li key={h.revision} className="rounded border border-line px-2 py-1">
              <span className="font-mono text-[12px] text-ink-3">r{h.revision}</span> {h.from_status ?? '—'} → <strong>{h.to_status}</strong> · {fmtTime(h.occurred_at)} · <Mono value={h.actor_id} short label="actor" />{h.reason ? <> · “{h.reason}”</> : null}
            </li>
          ))}
        </ol>
        {options.length > 0 && options.some((o) => store.can(transitionOperation(o))) ? (
          <div className="mt-3 grid grid-cols-1 gap-2 md:grid-cols-[14rem_1fr_auto] md:items-end">
            <FormField label="New status"><Select value={to} onChange={(e) => setTo(e.target.value)} options={[{ value: '', label: 'Choose…' }, ...options.filter((o) => store.can(transitionOperation(o))).map((o) => ({ value: o, label: o }))]} /></FormField>
            <FormField label="Note (at least 10 characters)" error={noteErr}><Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} /></FormField>
            <Button variant="primary" disabled={busy || !to || !!noteErr} onClick={() => void run(`Status changed to ${to}.`, () => store.endpoints.transitionExamination(ex.examination_id, { to_status: to, expected_revision: ex.revision, reason: note.trim() }), 'Status changed', true)}>Apply (revision {ex.revision})</Button>
          </div>
        ) : <p className="mt-2 text-[12px] text-ink-3">No transition is available to your role from {ex.status}.{ex.status === 'COMPLETED' || ex.status === 'FAILED' ? ' REVIEWED needs forensic.review and a reviewer who is not an examiner.' : ''}</p>}
      </Card>
    </div>
  );
}

function Runs({ ex, reload }: { ex: Examination; reload: () => void }) {
  const store = useStore();
  const [selected, setSelected] = useState<string | null>(ex.runs[0]?.run_id ?? null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<Result>(null);
  const start = async (reproduce: string | null) => {
    setBusy(true); setResult(null);
    try {
      const { data } = await store.endpoints.startRun(ex.examination_id, reproduce);
      setResult({ tone: 'info', title: reproduce ? 'Reproduction run recorded' : 'Run recorded', body: <>Run <Mono value={data.run_id} short label="run" /> {data.status}{data.reproduction_outcome ? <> · <Badge vocab={REPRODUCTION} value={data.reproduction_outcome} /></> : null}. Observations are tool observations, not findings.</> });
      setSelected(data.run_id); reload();
    } catch (e) { setResult(errorResult(e)); } finally { setBusy(false); }
  };
  return (
    <div className="flex flex-col gap-4">
      <ActionResult result={result} />
      {store.can('forensic.prepare') && (
        <div className="flex flex-wrap gap-2">
          <Button variant="primary" icon={<Play aria-hidden="true" size={14} />} disabled={busy || ex.status !== 'RUNNING'} disabledReason={ex.status !== 'RUNNING' ? 'Runs can start only while the examination is RUNNING.' : undefined} onClick={() => void start(null)}>Start run</Button>
          {selected && <Button icon={<RefreshCw aria-hidden="true" size={14} />} disabled={busy || ex.status !== 'RUNNING'} onClick={() => void start(selected)}>Reproduce selected run</Button>}
        </div>
      )}
      <DataTable caption="Runs" rows={ex.runs} rowKey={(r) => r.run_id} selectedKey={selected} empty="No run has been started."
        columns={[
          { key: 'id', header: 'Run', rowHeader: true, render: (r) => <button type="button" className="font-mono text-[12px] text-accent underline" onClick={() => setSelected(r.run_id)}>{r.run_id.slice(0, 8)}…<span className="sr-only"> show run detail</span></button> },
          { key: 'v', header: 'Version', render: (r) => r.run_version },
          { key: 's', header: 'Status', render: (r) => <Badge vocab={RUN_STATUS} value={r.status} /> },
          { key: 'rec', header: 'Recipe / tool', render: (r) => <span className="text-[12px]">{r.recipe_id} · {r.tool_version}</span> },
          { key: 'out', header: 'Output SHA-256', render: (r) => <Mono value={r.output_sha256} short label="output digest" /> },
          { key: 'rep', header: 'Reproduction', render: (r) => (r.reproduction_of ? <span className="text-[12px]">of <Mono value={r.reproduction_of} short label="reproduced run" /> <Badge vocab={REPRODUCTION} value={r.reproduction_outcome} /></span> : '—') },
          { key: 'at', header: 'Completed', render: (r) => fmtTime(r.completed_at) },
        ]} />
      {selected && <RunDetailView eid={ex.examination_id} rid={selected} />}
    </div>
  );
}

function RunDetailView({ eid, rid }: { eid: string; rid: string }) {
  const store = useStore();
  const load = useLive(`forensic:${eid}:run:${rid}`, (signal) => store.endpoints.run(eid, rid, { signal }));
  return (
    <LiveView uniformDenial load={load} what="This run">
      {(r: RunDetail) => (
        <Card title={`Run ${r.run_id.slice(0, 8)}… observations`} subtitle={`Recipe ${r.recipe.id} (SHA-256 ${r.recipe.sha256.slice(0, 12)}…), tool ${r.tool.name} ${r.tool.version}. Every observation has basis TOOL_OBSERVATION.`}>
          <DataTable caption="Tool observations" rows={r.observations} rowKey={(o) => o.observation_id}
            columns={[
              { key: 'o', header: '#', rowHeader: true, render: (o) => o.ordinal },
              { key: 'k', header: 'Kind', render: (o) => <span className="font-mono text-[12px]">{o.kind}</span> },
              { key: 'out', header: 'Outcome', render: (o) => <Badge vocab={OBSERVATION_OUTCOME} value={o.outcome} /> },
              { key: 'v', header: 'Value', render: (o) => <code className="block max-w-[28rem] whitespace-pre-wrap break-all text-[11.5px]">{JSON.stringify(o.value).slice(0, 400)}</code> },
              { key: 'i', header: 'Interval (ms)', render: (o) => (o.interval_ms ? `${o.interval_ms[0]} – ${o.interval_ms[1]}` : '—') },
              { key: 'c', header: 'Clock source', render: (o) => <span className="text-[12px]">{o.clock_source ?? '—'}</span> },
              { key: 'b', header: 'Basis', render: (o) => <span className="text-[12px]">{o.basis}</span> },
              { key: 'ref', header: 'Reference', render: (o) => <Mono value={`observation:${o.observation_id}`} short label="observation reference" /> },
            ]} />
        </Card>
      )}
    </LiveView>
  );
}

function Findings({ ex, reload }: { ex: Examination; reload: () => void }) {
  const store = useStore();
  const [statement, setStatement] = useState('');
  const [uncertainty, setUncertainty] = useState('');
  const [refs, setRefs] = useState('');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<Result>(null);
  const parsed = useMemo(() => parseSupportingRefs(refs), [refs]);
  const submit = async () => {
    setBusy(true); setResult(null);
    try {
      const { data } = await store.endpoints.addFinding(ex.examination_id, { statement: statement.trim(), uncertainty: uncertainty.trim(), supporting_refs: parsed.refs });
      const p = findingPresentation(data);
      setResult({ tone: 'info', title: 'Finding recorded as an examiner assertion', body: <>{p.label}. {p.note}</> });
      setStatement(''); setUncertainty(''); setRefs(''); reload();
    } catch (e) { setResult(errorResult(e)); } finally { setBusy(false); }
  };
  return (
    <div className="flex flex-col gap-4">
      <Alert tone="warning" title="Findings are examiner assertions">They are attributed, declared statements with stated uncertainty. They are not verified facts and never use the verified style.</Alert>
      <ul className="flex flex-col gap-2" data-testid="findings">
        {ex.findings.length === 0 && <li className="text-[13px] text-ink-3">No finding recorded.</li>}
        {ex.findings.map((f: Finding) => {
          const p = findingPresentation(f);
          return (
            <li key={f.finding_id} className="rounded border border-line px-3 py-2 text-[13px]" data-finding-tone={p.tone}>
              <div className="flex flex-wrap items-center gap-2"><TonePill tone={p.tone} label={p.label} testValue={`${f.basis}:${f.support_status}`} /><span className="text-[11.5px] text-ink-3">r{f.revision} · {fmtTime(f.asserted_at)} · <Mono value={f.asserted_by} short label="examiner" /></span></div>
              <p className="mt-1 text-ink-1">{f.statement}</p>
              <p className="mt-0.5 text-[12px] text-ink-2"><span className="font-semibold">Uncertainty:</span> {f.uncertainty}</p>
              <p className="mt-0.5 text-[12px] text-ink-3">{f.verification}</p>
              {f.supporting_refs.length > 0 && <p className="mt-0.5 text-[12px] text-ink-3">Supporting references: {f.supporting_refs.map((r) => <span key={r} className="mr-2 font-mono">{r}</span>)}</p>}
            </li>
          );
        })}
      </ul>
      {store.can('forensic.prepare') && (
        <Card title="Record a finding" subtitle="References must be observation:, evidence:, derived: or run: identifiers of this examination.">
          <div className="grid grid-cols-1 gap-3">
            <FormField label="Statement" required><Textarea value={statement} onChange={(e) => setStatement(e.target.value)} maxLength={4000} rows={2} /></FormField>
            <FormField label="Uncertainty" required hint="State what limits this assertion."><Input value={uncertainty} onChange={(e) => setUncertainty(e.target.value)} maxLength={1000} /></FormField>
            <FormField label="Supporting references" error={parsed.invalid.length ? `Not a valid reference: ${parsed.invalid.slice(0, 3).join(', ')}` : null}><Input value={refs} onChange={(e) => setRefs(e.target.value)} placeholder="observation:<uuid> evidence:<uuid>" /></FormField>
          </div>
          <div className="mt-3"><Button variant="primary" disabled={busy || statement.trim().length < 3 || uncertainty.trim().length < 3 || parsed.invalid.length > 0} onClick={() => void submit()}>Record finding</Button></div>
          <div className="mt-3"><ActionResult result={result} /></div>
        </Card>
      )}
    </div>
  );
}

function DerivedArtifacts({ ex, reload }: { ex: Examination; reload: () => void }) {
  const store = useStore();
  const [file, setFile] = useState<File | null>(null);
  const [parent, setParent] = useState(ex.evidence_scope[0] ? `EVIDENCE:${ex.evidence_scope[0].evidence_id}` : '');
  const [transformation, setTransformation] = useState('');
  const [toolName, setToolName] = useState('');
  const [toolVersion, setToolVersion] = useState('');
  const [purpose, setPurpose] = useState('');
  const [progress, setProgress] = useState(0);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<Result>(null);
  const ctrl = useRef<AbortController | null>(null);
  const tooLarge = !!file && file.size > 16 * 1024 * 1024;
  const parentOptions = [...ex.evidence_scope.map((s) => `EVIDENCE:${s.evidence_id}`), ...ex.derived_artifacts.map((d) => `DERIVED:${d.derived_id}`)];
  const upload = async () => {
    if (!file) return;
    setBusy(true); setResult(null); setProgress(0);
    ctrl.current = store.controller();
    try {
      const { data } = await store.endpoints.registerDerived(ex.examination_id, file, { parents: [parent], transformation: transformation.trim(), toolName: toolName.trim(), toolVersion: toolVersion.trim(), purpose: purpose.trim(), mediaType: file.type || 'application/octet-stream' },
        { signal: ctrl.current.signal, onProgress: (s, t) => setProgress(t ? Math.round((s / t) * 100) : 0) });
      setResult({ tone: 'info', title: 'Derived artifact registered', body: <>Derived <Mono value={data.derived_id} short label="derived" />, SHA-256 <Mono value={data.sha256} short label="derived digest" />. {data.relation_to_original}</> });
      reload();
    } catch (e) { setResult(errorResult(e)); } finally { setBusy(false); ctrl.current = null; }
  };
  const download = async (did: string, expected: string) => {
    setResult(null);
    try {
      const { blob, declaredSha256 } = await store.endpoints.derivedContent(did);
      const out = await saveVerified(blob, declaredSha256, `${did}.bin`, expected);
      setResult(out.ok
        ? { tone: 'info', title: 'Derived artifact saved as a file', body: <>Recomputed SHA-256 in this browser agrees with the digest the server declared: <Mono value={out.sha256} label="SHA-256" />. This is checksum agreement only. Both values come from the same server, so it does not establish authenticity; that needs the independent verifier with an independently obtained trust configuration. The content was not opened.</> }
        : { tone: 'error', title: 'Integrity mismatch — not saved', body: out.reason });
    } catch (e) { setResult(errorResult(e)); }
  };
  return (
    <div className="flex flex-col gap-4">
      <ActionResult result={result} />
      <DataTable caption="Derived artifacts" rows={ex.derived_artifacts} rowKey={(d) => d.derived_id} empty="No derived artifact registered."
        columns={[
          { key: 'id', header: 'Derived', rowHeader: true, render: (d) => <Mono value={d.derived_id} short label="derived id" /> },
          { key: 'p', header: 'Parents', render: (d) => <span className="text-[12px]">{d.parents.map((p) => `${p.type}:${p.id.slice(0, 8)}…`).join(', ')}</span> },
          { key: 't', header: 'Transformation / tool', render: (d) => <span className="text-[12px]">{d.transformation} · {d.tool.name} {d.tool.version}</span> },
          { key: 'h', header: 'SHA-256', render: (d) => <Mono value={d.sha256} short label="derived digest" /> },
          { key: 's', header: 'Size', render: (d) => fmtBytes(d.size_bytes) },
          { key: 'r', header: 'Relation to original', render: (d) => <span className="text-[12px]">{d.relation_to_original}</span> },
          { key: 'x', header: 'Download', render: (d) => <Button size="sm" icon={<Download aria-hidden="true" size={13} />} onClick={() => void download(d.derived_id, d.sha256)}>Save<span className="sr-only"> derived {d.derived_id}</span></Button> },
        ]} />
      {store.can('forensic.prepare') && (
        <Card title="Register a derived artifact" subtitle="Raw bytes, at most 16 MiB. Stored separately from the original with its own identity, digest and lineage.">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <FormField label="File" required error={tooLarge ? 'The file exceeds 16 MiB.' : null}><Input type="file" onChange={(e: ChangeEvent<HTMLInputElement>) => setFile(e.target.files?.[0] ?? null)} disabled={busy} /></FormField>
            <FormField label="Parent" required><Select value={parent} onChange={(e) => setParent(e.target.value)} options={[{ value: '', label: 'Choose…' }, ...parentOptions.map((p) => ({ value: p, label: p }))]} /></FormField>
            <FormField label="Transformation" required><Input value={transformation} onChange={(e) => setTransformation(e.target.value)} maxLength={200} /></FormField>
            <FormField label="Purpose" required><Input value={purpose} onChange={(e) => setPurpose(e.target.value)} maxLength={200} /></FormField>
            <FormField label="Tool name" required><Input value={toolName} onChange={(e) => setToolName(e.target.value)} maxLength={100} /></FormField>
            <FormField label="Tool version" required><Input value={toolVersion} onChange={(e) => setToolVersion(e.target.value)} maxLength={50} /></FormField>
          </div>
          <div className="mt-3 flex flex-wrap items-center gap-3">
            <Button variant="primary" icon={<Send aria-hidden="true" size={14} />} disabled={busy || !file || tooLarge || !parent || !transformation.trim() || !toolName.trim() || !toolVersion.trim() || !purpose.trim()} onClick={() => void upload()}>{busy ? 'Uploading…' : 'Register'}</Button>
            {busy && <Button variant="ghost" onClick={() => ctrl.current?.abort()}>Cancel</Button>}
            {busy && <progress max={100} value={progress} aria-label="Derived upload progress" className="h-2 w-40" />}
          </div>
        </Card>
      )}
    </div>
  );
}

function TimelinePanel({ ex, reload }: { ex: Examination; reload: () => void }) {
  const store = useStore();
  const canRead = store.can('forensic.timeline_read');
  const load = useLive(canRead ? `forensic:${ex.examination_id}:timeline:${ex.revision}:${ex.timelines.length}` : null, (signal) => store.endpoints.timelinePreview(ex.examination_id, { signal }), { cache: false });
  const [result, setResult] = useState<Result>(null);
  const publish = async () => {
    setResult(null);
    try {
      const { data } = await store.endpoints.publishTimeline(ex.examination_id);
      setResult({ tone: 'info', title: `Timeline revision ${data.revision ?? '?'} published`, body: <>Content SHA-256 <Mono value={data.content_sha256} label="timeline content digest" /></> });
      reload();
    } catch (e) { setResult(errorResult(e)); }
  };
  return (
    <div className="flex flex-col gap-4">
      <ActionResult result={result} />
      <Card title="Published revisions" subtitle="Each publication is a new revision; earlier revisions are kept.">
        <DataTable caption="Published timeline revisions" rows={ex.timelines} rowKey={(t) => t.timeline_id} empty="No revision published."
          columns={[
            { key: 'r', header: 'Revision', rowHeader: true, render: (t) => t.revision },
            { key: 'h', header: 'Content SHA-256', render: (t) => <Mono value={t.content_sha256} short label="content digest" /> },
            { key: 'b', header: 'Published by', render: (t) => <Mono value={t.published_by} short label="publisher" /> },
            { key: 'a', header: 'Published', render: (t) => fmtTime(t.published_at) },
          ]} />
        {store.can('forensic.adjudicate') && <div className="mt-3"><Button onClick={() => void publish()}>Publish a new revision</Button></div>}
      </Card>
      {!canRead ? <NoAccess operation="forensic.timeline_read" /> : (
        <LiveView uniformDenial load={load} what="the timeline preview">
          {(t) => (
            <Card title="Computed preview (not published)" subtitle={`Rule: ${t.content.rule}. Content SHA-256 ${t.content_sha256.slice(0, 16)}….`}>
              <p className="mb-2 text-[12px] text-st-missing" role="note" data-testid="timeline-preview-label">Computed preview: this is recomputed on request and is not a published revision.</p>
              <ol className="flex flex-col gap-1 text-[13px]" aria-label="Timeline entries">
                {t.content.entries.map((e) => (
                  <li key={e.ref} className="rounded border border-line px-2 py-1"><span className="font-mono text-[12px]">{e.ref}</span> · {e.kind} · {e.interval_ms ? `${e.interval_ms[0]}–${e.interval_ms[1]} ms` : 'no interval'} · {e.clock_source ?? 'clock unknown'} · {e.outcome} · {e.basis}</li>
                ))}
              </ol>
              <p className="mt-2 text-[12px] text-ink-2">{t.content.definite_order.length} definitely ordered pair(s); {t.content.unresolved_pairs.length} overlapping pair(s) left unordered{t.content.pair_lists_truncated ? ' (pair lists truncated by the server)' : ''}; {t.content.conflicts.length} conflict(s).</p>
            </Card>
          )}
        </LiveView>
      )}
    </div>
  );
}

function ExportHistory({ ex }: { ex: Examination }) {
  const store = useStore();
  const [result, setResult] = useState<Result>(null);
  const history = useLive(`forensic:${ex.examination_id}:history:${ex.revision}`, (signal) => store.endpoints.examinationHistory(ex.examination_id, { signal }), { cache: false });
  const doExport = async () => {
    setResult(null);
    try {
      const { data, raw } = await store.endpoints.exportExamination(ex.examination_id);
      const blob = new Blob([JSON.stringify(raw, null, 1)], { type: 'application/json' });
      const out = await saveVerified(blob, null, `examination-${ex.examination_id}.json`);
      setResult({ tone: 'info', title: 'Examination export saved', body: <>Schema {data.export.schema}. Server-declared export SHA-256 (RFC 8785 JCS over the export object, not recomputed here): <Mono value={data.export_sha256} label="export digest" />. The export contains no original evidence bytes. Saved file SHA-256 <Mono value={out.sha256} short label="file digest" />.</> });
    } catch (e) { setResult(errorResult(e)); }
  };
  return (
    <div className="flex flex-col gap-4">
      <ActionResult result={result} />
      <Card title="Export" subtitle="veritrace.forensic-examination-export/v1 — a JSON document with the examination, runs and custody references. It contains no original bytes.">
        <Button icon={<Download aria-hidden="true" size={14} />} onClick={() => void doExport()}>Download export (JSON)</Button>
      </Card>
      <Card title="History" subtitle="Audit entries for this examination, its runs, findings and artifacts.">
        <LiveView uniformDenial load={history} what="history" empty={(x) => x.length === 0}>
          {(items) => (
            <DataTable<HistoryEntry> caption="Examination history" rows={items} rowKey={(h) => String(h.seq)} initialSort={{ key: 'seq', dir: 'desc' }}
              columns={[
                { key: 'seq', header: 'Seq', rowHeader: true, render: (h) => h.seq, sortValue: (h) => h.seq },
                { key: 't', header: 'Time', render: (h) => fmtTime(h.occurred_at) },
                { key: 'a', header: 'Action', render: (h) => <span className="font-mono text-[12px]">{h.action}</span> },
                { key: 'o', header: 'Outcome', render: (h) => <Badge vocab={AUDIT_OUTCOME} value={h.outcome} /> },
                { key: 'r', header: 'Resource', render: (h) => <span className="text-[12px]">{h.resource_type ?? '—'} <Mono value={h.resource_id} short label="resource" /></span> },
                { key: 'p', header: 'Principal', render: (h) => <Mono value={h.principal_id} short label="principal" /> },
              ]} />
          )}
        </LiveView>
      </Card>
    </div>
  );
}

/** Prefer the server's scoped filter and retain a bounded read for historical backends. */
export const MAX_SCAN = 25;
export function ExaminationsForEvidence({ evidenceId }: { evidenceId: string }) {
  const store = useStore();
  const can = store.can('forensic.read');
  const load = useLive(can ? `forensic:by-evidence:${evidenceId}` : null, async (signal) => {
    const result = await store.endpoints.examinationsForEvidence(evidenceId, { signal });
    if (result.evidence_filter === evidenceId) {
      return { source: 'server' as const, hits: result.items, limitReached: result.limit_reached === true };
    }
    if (result.evidence_filter !== null) throw new Error('The examination filter response names a different evidence item.');
    const candidates = result.items.filter((x) => x.evidence_count > 0);
    const scanned = candidates.slice(0, MAX_SCAN);
    const details = await Promise.all(scanned.map((x) => store.endpoints.examination(x.examination_id, { signal })));
    return { source: 'historical' as const, visible: result.items.length, candidates: candidates.length,
      scanned: scanned.length, hits: details.filter((d) => d.evidence_scope.some((s) => s.evidence_id === evidenceId)) };
  });
  if (!can) return null;
  return (
    <Card title="Examinations using this evidence" subtitle="Digital Forensics (nested Evidence Vault view, AD-F03-01).">
      <LiveView uniformDenial load={load} what="examinations">
        {(r) => (
          <div className="flex flex-col gap-2 text-[13px]" data-testid="exams-for-evidence">
            {r.hits.length === 0 ? <p className="text-ink-3">No matching examination found.</p> : (
              <ul className="flex flex-col gap-1">{r.hits.map((h) => <li key={h.examination_id}><a className="text-accent underline" href={forensicsHref(h.examination_id)}>{h.title}</a> · <Badge vocab={EXAMINATION_STATUS} value={h.status} /></li>)}</ul>
            )}
            {r.source === 'historical' ? (
              <p className="text-[12px] text-ink-3">Checked {r.scanned} of {r.candidates} examination(s) with evidence ({r.visible} visible to you).{r.scanned < r.candidates ? ' This older server only supports a partial search.' : ''}</p>
            ) : r.limitReached && <p className="text-[12px] text-ink-3">The server returned its maximum of 200 matches.</p>}
          </div>
        )}
      </LiveView>
    </Card>
  );
}
