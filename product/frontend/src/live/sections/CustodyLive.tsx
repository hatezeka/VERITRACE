/**
 * DASH-04 Chain of Custody (MEC05 IF-13, CAP-11-01/02 — laboratory).
 *
 * Mandatory display rules: kinds pass through unchanged; every record is UNSIGNED (PD-04); receipt attestation is
 * BLOCKED (PD-02) and shown as UNKNOWN; the server's assurance strings are shown verbatim; DISPUTED actions and
 * conflicts are shown, not hidden or styled as errors; custody verification is INCONCLUSIVE at best and never uses
 * the verified tone; the custody timeline is the only source for holders (never the audit log).
 */
import { useMemo, useState, type ChangeEvent, type ReactNode } from 'react';
import { ArrowLeft, FileSearch, Gavel, ShieldAlert } from 'lucide-react';
import { href } from '../../app/router';
import { inventoryFor } from '../domain/inventory';
import {
  CHECK_OUTCOME_CUSTODY, CONFLICT_STATUS, CUSTODY_ACTION_STATE, CUSTODY_CHECK_DISPOSITION, CUSTODY_KINDS, CUSTODY_STATUS, custodyAssurance,
  custodyKindText, custodyProposalProblems, holderRows, isParty,
} from '../domain/mec05';
import { ActionResult, Badge, Button, Dl, LiveView, Mono, SectionHeader, fmtTime, useLive, useSession, useStore } from '../ui/core';
import { errorResult } from './ForensicsLive';
import { decode, DecodeError } from '../api/decode';
import { CustodyCheckReport, type CustodyAction, type CustodyCheck, type CustodyTimeline } from '../api/mec05';
import type { CustodyKind } from '../api/endpoints';
import { Card } from '../../components/ui/Card';
import { DataTable } from '../../components/ui/DataTable';
import { Input, Select } from '../../components/ui/Input';
import { FormField } from '../../components/ui/FormField';
import { Alert } from '../../components/ui/Alert';
import { KeyValue, TonePill } from '../../components/forensic/Forensic';

const INV = inventoryFor('DASH-04');
type Result = { tone: 'success' | 'error' | 'warning' | 'info'; title: string; body: ReactNode } | null;
const newKey = () => (crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-${Math.random().toString(16).slice(2)}`);

export function CustodyLive({ detail }: { detail: string | null }) {
  return (
    <div className="flex flex-col gap-4">
      <SectionHeader inv={INV}>
        {detail && <a href={href('chain-of-custody')} className="inline-flex w-fit items-center gap-1 text-[13px] text-accent hover:underline"><ArrowLeft aria-hidden="true" size={14} /> Open actions</a>}
      </SectionHeader>
      <FixedAssurance />
      {detail ? <TimelineView evidenceId={detail} /> : <><OpenActions /><EvidenceChooser /><CustodyCheckInspector /></>}
    </div>
  );
}

function FixedAssurance() {
  return (
    <div data-testid="custody-assurance-fixed" className="flex flex-wrap gap-2">
      <TonePill tone="neutral" label="Records UNSIGNED (PD-04)" testValue="UNSIGNED" />
      <TonePill tone="unavailable" label="Receipt attestation BLOCKED (PD-02) — receipt UNKNOWN" testValue="RECEIPT_UNKNOWN" />
      <TonePill tone="uncertain" label="Custody verification: INCONCLUSIVE at best" testValue="INCONCLUSIVE" />
    </div>
  );
}

function ActionsTable({ rows, caption, onPick }: { rows: readonly CustodyAction[]; caption: string; onPick?: (a: CustodyAction) => void }) {
  return (
    <DataTable<CustodyAction> caption={caption} rows={rows} rowKey={(a) => a.action_id} empty="No custody action."
      columns={[
        { key: 'id', header: 'Action', rowHeader: true, render: (a) => (onPick ? <button type="button" className="font-mono text-[12px] text-accent underline" onClick={() => onPick(a)}>{a.action_id.slice(0, 8)}…<span className="sr-only"> select action</span></button> : <Mono value={a.action_id} short label="action" />) },
        { key: 'kind', header: 'Kind (as recorded)', render: (a) => { const k = custodyKindText(a.kind); return <span className="font-mono text-[12px]" data-kind={a.kind}>{k.text}{k.recognised ? '' : ' (unrecognised kind)'}</span>; } },
        { key: 'state', header: 'State', render: (a) => <Badge vocab={CUSTODY_ACTION_STATE} value={a.state} context="Custody state" /> },
        { key: 'ev', header: 'Evidence (version)', render: (a) => <a className="font-mono text-[12px] text-accent underline" href={href('chain-of-custody', a.evidence_id)}>{a.evidence_id.slice(0, 8)}… v{a.evidence_version}</a> },
        { key: 'by', header: 'Requested by', render: (a) => a.requested_by.username },
        { key: 'to', header: 'Recipient / location', render: (a) => a.recipient?.username ?? a.storage_location ?? '—' },
        { key: 'ap', header: 'Approval', render: (a) => (a.approval ? <span className="text-[12px]">{a.approval.decision} by {a.approval.approver.username}{a.approval.valid_until ? `, until ${fmtTime(a.approval.valid_until)}` : ''}</span> : '—') },
        { key: 'rec', header: 'Recorded', render: (a) => (a.recorded_at ? <span className="text-[12px]">{fmtTime(a.recorded_at)} by {a.recorded_by?.username ?? '—'} · unsigned</span> : '—') },
        { key: 'sig', header: 'Signature', render: () => <span className="text-[12px]" data-signature="UNSIGNED">UNSIGNED (PD-04)</span> },
        { key: 'rcpt', header: 'Receipt', render: () => <span className="text-[12px]" data-receipt="UNKNOWN">UNKNOWN (PD-02)</span> },
      ]} />
  );
}

function OpenActions() {
  const store = useStore();
  const load = useLive('custody:open', (signal) => store.endpoints.openCustodyActions({ signal }), { cache: false });
  const [selected, setSelected] = useState<CustodyAction | null>(null);
  return (
    <Card title="Open custody actions" subtitle="PROPOSED and AUTHORIZED actions in your scope. This is not a per-evidence custody summary: coverage is partial until a summary route exists (BR-F0301-04).">
      <LiveView uniformDenial load={load} what="open custody actions">
        {(items) => (
          <div className="flex flex-col gap-3">
            <p className="text-[12px] text-st-missing" role="note" data-testid="open-actions-partial">Partial view: open actions only. Recorded, rejected and disputed actions appear in each evidence item’s custody timeline.</p>
            <ActionsTable rows={items} caption="Open custody actions" onPick={setSelected} />
            {selected && <ActionPanel action={selected} onDone={() => { setSelected(null); load.reload(); }} />}
          </div>
        )}
      </LiveView>
    </Card>
  );
}

function EvidenceChooser() {
  const store = useStore();
  const can = store.can('evidence.read');
  const load = useLive(can ? 'evidence:list' : null, (signal) => store.endpoints.listEvidence({ signal }));
  const [id, setId] = useState('');
  const err = id && !/^[0-9a-f-]{36}$/i.test(id.trim()) ? 'Enter an evidence UUID.' : null;
  return (
    <Card title="Custody timeline of an evidence item" subtitle="The timeline is the only source of custody holders.">
      <div className="flex flex-wrap items-end gap-2">
        <FormField label="Evidence id" error={err}><Input value={id} onChange={(e) => setId(e.target.value)} maxLength={36} /></FormField>
        <a className={`inline-flex h-9 items-center rounded border border-line px-3 text-sm ${!id || err ? 'pointer-events-none opacity-50' : 'hover:bg-surface-3'}`} aria-disabled={!id || !!err} href={!id || err ? undefined : href('chain-of-custody', id.trim().toLowerCase())}>Open timeline</a>
      </div>
      {can && (
        <LiveView uniformDenial load={load} what="evidence" empty={(x) => x.length === 0}>
          {(items) => (
            <ul className="mt-3 grid grid-cols-1 gap-1 sm:grid-cols-2">
              {items.slice(0, 20).map((e) => <li key={e.evidence_id}><a className="block rounded border border-line px-2 py-1.5 text-[13px] hover:bg-surface-3" href={href('chain-of-custody', e.evidence_id)}><span className="font-mono text-[12px] text-accent">{e.evidence_id.slice(0, 8)}…</span> <span className="text-ink-2">{e.source_id}</span></a></li>)}
            </ul>
          )}
        </LiveView>
      )}
    </Card>
  );
}

function TimelineView({ evidenceId }: { evidenceId: string }) {
  const store = useStore();
  const load = useLive(`custody:${evidenceId}`, (signal) => store.endpoints.custodyTimeline(evidenceId, { signal }), { cache: false });
  return <LiveView uniformDenial load={load} what="This evidence item’s custody" lines={8}>{(t) => <TimelineBody t={t} reload={load.reload} />}</LiveView>;
}

function TimelineBody({ t, reload }: { t: CustodyTimeline; reload: () => void }) {
  const store = useStore();
  const a = custodyAssurance(t);
  const [selected, setSelected] = useState<CustodyAction | null>(null);
  const disputed = useMemo(() => new Set(t.disputed_actions), [t]);
  return (
    <>
      <Card title={`Custody of evidence ${t.evidence_id.slice(0, 8)}…`} subtitle={`Schema ${t.schema}.`}>
        <div className="flex flex-col gap-3">
          <p className="text-[12px] text-ink-3">Exact version SHA-256 <Mono value={t.evidence_sha256} label="exact version SHA-256" /></p>
          <div className="flex flex-wrap items-center gap-2" data-testid="custody-status"><Badge vocab={CUSTODY_STATUS} value={t.status} context="Custody status" /></div>
          <Dl cols={3}>
            <KeyValue label="Current holder (head)">{t.head.holder ?? '—'}</KeyValue>
            <KeyValue label="Storage location">{t.head.storage_location ?? '—'}</KeyValue>
            <KeyValue label="Head action / revision"><Mono value={t.head.action_id} short label="head action" /> r{t.head.revision}{t.head.closed ? ' · closed' : ''}</KeyValue>
          </Dl>
          <div data-testid="custody-assurance">
            <Alert tone="warning" title="Custody assurance (server statements, verbatim)">
              <ul className="list-disc pl-5 text-[12.5px]">
                <li><span className="font-semibold">Custody:</span> <span data-assurance="custody">{a.notes.custody}</span></li>
                <li><span className="font-semibold">Integrity:</span> <span data-assurance="integrity">{a.notes.integrity}</span></li>
                <li><span className="font-semibold">Receipt attestation:</span> <span data-assurance="receipt_attestation">{a.notes.receipt_attestation}</span></li>
                <li><span className="font-semibold">Record signature:</span> <span data-assurance="record_signature">{a.notes.record_signature}</span></li>
              </ul>
            </Alert>
          </div>
        </div>
      </Card>
      <Card title="Holders over time" subtitle="From the custody timeline only; never derived from the audit log.">
        <ol className="flex flex-col gap-1 text-[13px]" aria-label="Custody holders, in recorded order" data-testid="holders">
          {holderRows(t).length === 0 && <li className="text-ink-3">No recorded custody action.</li>}
          {holderRows(t).map((h) => (
            <li key={h.action_id} className="rounded border border-line px-2 py-1">
              {h.order}. <span className="font-mono text-[12px]">{custodyKindText(h.kind).text}</span> → holder <strong>{h.holder_after ?? '—'}</strong> · <Badge vocab={CUSTODY_ACTION_STATE} value={h.state} /> · {fmtTime(h.recorded_at)} by {h.recorded_by?.username ?? '—'} · unsigned
            </li>
          ))}
        </ol>
      </Card>
      <Card title="All actions (including rejected and disputed)" subtitle={`${t.actions.length} action(s); ${t.recorded_chain.length} on the recorded chain; ${t.disputed_actions.length} disputed.`}>
        <ActionsTable rows={t.actions} caption="Custody actions" onPick={setSelected} />
        {selected && <div className="mt-3"><ActionPanel action={selected} onDone={() => { setSelected(null); reload(); }} /></div>}
      </Card>
      <Card title="Conflicts" subtitle="Disputes stay beside the recorded facts; nothing is rewritten.">
        <DataTable caption="Custody conflicts" rows={t.conflicts} rowKey={(c) => c.conflict_id} empty="No conflict."
          columns={[
            { key: 'c', header: 'Conflict', rowHeader: true, render: (c) => <Mono value={c.conflict_id} short label="conflict" /> },
            { key: 'k', header: 'Category', render: (c) => <span className="font-mono text-[12px]">{c.category}</span> },
            { key: 's', header: 'Status', render: (c) => <Badge vocab={CONFLICT_STATUS} value={c.status} /> },
            { key: 'r', header: 'Refers to', render: (c) => <span className="text-[12px]">{c.refs.join(', ')}</span> },
            { key: 'd', header: 'Detail', render: (c) => <span className="text-[12px]">{c.detail ?? '—'}</span> },
            { key: 't', header: 'Raised', render: (c) => fmtTime(c.raised_at) },
          ]} />
      </Card>
      {store.can('custody.request') && <ProposeAction t={t} disputed={disputed} onDone={reload} />}
    </>
  );
}

function ProposeAction({ t, disputed, onDone }: { t: CustodyTimeline; disputed: ReadonlySet<string>; onDone: () => void }) {
  const store = useStore();
  const [kind, setKind] = useState<CustodyKind | ''>(t.head.action_id ? '' : 'ESTABLISH');
  const [reason, setReason] = useState('');
  const [recipient, setRecipient] = useState('');
  const [location, setLocation] = useState('');
  const [corrects, setCorrects] = useState('');
  const [key, setKey] = useState(newKey);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<Result>(null);
  const problems = kind ? custodyProposalProblems({ kind, reason, recipient, storageLocation: location, correctsActionId: corrects || undefined }, disputed) : [];
  const me = useSession().principal?.username ?? '';
  const notHolder = !!t.head.action_id && !!t.head.holder && t.head.holder !== me;
  const submit = async () => {
    if (!kind) return;
    setBusy(true); setResult(null);
    try {
      const body = {
        kind, reason: reason.trim(),
        ...(t.head.action_id ? { expected_predecessor_id: t.head.action_id } : {}),
        ...(recipient.trim() ? { recipient: recipient.trim() } : {}),
        ...(location.trim() ? { storage_location: location.trim() } : {}),
        ...(corrects ? { corrects_action_id: corrects } : {}),
      };
      const { status, data } = await store.endpoints.proposeCustody(t.evidence_id, body, key);
      setResult({ tone: 'info', title: data.replayed ? 'Replay — existing proposal returned (HTTP 200)' : 'Custody action proposed (HTTP 201)', body: <>{data.kind} is {data.state}. A distinct approver must decide it before it can be recorded. HTTP {status}.</> });
      setKey(newKey()); setReason(''); onDone();
    } catch (e) {
      const r = errorResult(e);
      setResult(r);
    } finally { setBusy(false); }
  };
  return (
    <Card title="Propose a custody action" subtitle={`Sent with expected_predecessor_id = the head (${t.head.action_id ? `${t.head.action_id.slice(0, 8)}…` : 'none: ESTABLISH'}) and an Idempotency-Key. A stale head is refused (409).`}>
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <FormField label="Kind" required><Select value={kind} onChange={(e) => setKind(e.target.value as CustodyKind | '')} options={[{ value: '', label: 'Choose…' }, ...CUSTODY_KINDS.map((k) => ({ value: k, label: k }))]} /></FormField>
        <FormField label="Reason" required><Input value={reason} onChange={(e) => setReason(e.target.value)} maxLength={1000} /></FormField>
        {['TRANSFER', 'EXAMINATION_HANDOVER', 'RETURN'].includes(kind) && <FormField label="Recipient (username)" required hint="The recipient records the action."><Input value={recipient} onChange={(e) => setRecipient(e.target.value)} maxLength={128} /></FormField>}
        {kind === 'STORAGE_ASSIGNMENT' && <FormField label="Storage location" required><Input value={location} onChange={(e) => setLocation(e.target.value)} maxLength={200} /></FormField>}
        {kind === 'CORRECTION' && <FormField label="Corrects (a DISPUTED action)" required><Select value={corrects} onChange={(e) => setCorrects(e.target.value)} options={[{ value: '', label: 'Choose…' }, ...[...disputed].map((d) => ({ value: d, label: d }))]} /></FormField>}
      </div>
      {notHolder && <p className="mt-2 text-[12px] text-ink-3" data-testid="holder-note">Only the current custody holder ({t.head.holder}) may propose the next action; the server refuses other principals.</p>}
      {problems.length > 0 && kind && <ul className="mt-2 list-disc pl-5 text-[12px] text-st-missing" data-testid="custody-problems">{problems.map((p) => <li key={p}>{p}</li>)}</ul>}
      <div className="mt-3 flex flex-wrap items-center gap-3">
        <Button variant="primary" disabled={busy || !kind || problems.length > 0} onClick={() => void submit()}>Propose</Button>
        <span className="text-[12px] text-ink-3">Idempotency key: <Mono value={key} short label="idempotency key" /></span>
      </div>
      <div className="mt-3" data-testid="custody-propose-result"><ActionResult result={result} /></div>
    </Card>
  );
}

function ActionPanel({ action, onDone }: { action: CustodyAction; onDone: () => void }) {
  const store = useStore();
  const session = useSession();
  const me = session.principal?.principal_id ?? '';
  const party = isParty(action, me);
  const [reason, setReason] = useState('');
  const [validUntil, setValidUntil] = useState('');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<Result>(null);
  const act = async (title: string, f: () => Promise<{ data: CustodyAction }>) => {
    setBusy(true); setResult(null);
    try { const { data } = await f(); setResult({ tone: 'info', title, body: <>The action is now <Badge vocab={CUSTODY_ACTION_STATE} value={data.state} />. Recorded custody remains an unsigned application assertion.</> }); onDone(); }
    catch (e) { setResult(errorResult(e)); }
    finally { setBusy(false); }
  };
  const vu = validUntil ? new Date(validUntil) : null;
  const vuIso = vu && !Number.isNaN(vu.getTime()) ? vu.toISOString() : undefined;
  return (
    <div className="rounded border border-line p-3" data-testid="custody-action-panel">
      <h3 className="text-[14px] font-semibold text-ink-1">Action {action.action_id.slice(0, 8)}… · <span className="font-mono">{custodyKindText(action.kind).text}</span> · <Badge vocab={CUSTODY_ACTION_STATE} value={action.state} /></h3>
      <p className="mt-1 text-[12px] text-ink-3">Request digest <Mono value={action.request_sha256} short label="request digest" /> · reason “{action.reason}”.{party ? ' You are a party to this action: you cannot approve or challenge it (separation of duties).' : ''}</p>
      <div className="mt-2 grid grid-cols-1 gap-2 md:grid-cols-2">
        <FormField label="Reason for your decision"><Input value={reason} onChange={(e) => setReason(e.target.value)} maxLength={1000} /></FormField>
        {action.state === 'PROPOSED' && store.can('custody.approve') && <FormField label="Approval valid until (optional)"><Input type="datetime-local" value={validUntil} onChange={(e: ChangeEvent<HTMLInputElement>) => setValidUntil(e.target.value)} /></FormField>}
      </div>
      <div className="mt-2 flex flex-wrap gap-2">
        {action.state === 'PROPOSED' && store.can('custody.approve') && <>
          <Button variant="primary" icon={<Gavel aria-hidden="true" size={14} />} disabled={busy || reason.trim().length < 3} onClick={() => void act('Decision recorded: APPROVED', () => store.endpoints.decideCustody(action.action_id, { decision: 'APPROVED', reason: reason.trim(), ...(vuIso ? { valid_until: vuIso } : {}) }))}>Approve</Button>
          <Button disabled={busy || reason.trim().length < 3} onClick={() => void act('Decision recorded: DENIED', () => store.endpoints.decideCustody(action.action_id, { decision: 'DENIED', reason: reason.trim() }))}>Deny</Button>
        </>}
        {action.state === 'AUTHORIZED' && store.can('custody.request') && <Button variant="primary" disabled={busy} onClick={() => void act('Record attempted', () => store.endpoints.recordCustody(action.action_id))}>Record (named executor)</Button>}
        {action.state === 'AUTHORIZED' && store.can('custody.request') && action.recipient && <Button disabled={busy || reason.trim().length < 3} onClick={() => void act('Declined by the recipient', () => store.endpoints.declineCustody(action.action_id, reason.trim()))}>Decline (named recipient)</Button>}
        {action.state === 'RECORDED' && store.can('custody.approve') && <Button icon={<ShieldAlert aria-hidden="true" size={14} />} disabled={busy || reason.trim().length < 3} onClick={() => void act('Challenge recorded', () => store.endpoints.challengeCustody(action.action_id, reason.trim()))}>Challenge</Button>}
      </div>
      <p className="mt-2 text-[12px] text-ink-3">Recording is never retried automatically. A 409 leaves the action DISPUTED or held; reload and decide again.</p>
      <div className="mt-2" data-testid="custody-action-result"><ActionResult result={result} /></div>
    </div>
  );
}

/**
 * Inspects a custody-check report produced by `python -m veritrace_verify custody-check` (CLI). The file is read in
 * this browser only; it is not uploaded. A report that claims VERIFIED or verified: true is rejected as contradictory.
 */
function CustodyCheckInspector() {
  const [report, setReport] = useState<CustodyCheck | null>(null);
  const [error, setError] = useState<string | null>(null);
  const pick = async (e: ChangeEvent<HTMLInputElement>) => {
    setReport(null); setError(null);
    const f = e.target.files?.[0];
    if (!f) return;
    if (f.size > 1024 * 1024) { setError('The file exceeds 1 MiB.'); return; }
    try { setReport(decode(CustodyCheckReport, JSON.parse(await f.text()))); }
    catch (x) { setError(x instanceof DecodeError ? `Rejected: ${x.message}. A custody check can never report VERIFIED.` : 'The file is not valid JSON.'); }
  };
  return (
    <Card title="Inspect an independent custody-check report" subtitle="Local file only (not uploaded). Produced by the independent verifier CLI on an exported custody timeline.">
      <FormField label="custody-check JSON report"><Input type="file" accept="application/json,.json" onChange={(e) => void pick(e)} /></FormField>
      {error && <div className="mt-2"><Alert tone="error" title="Report rejected">{error}</Alert></div>}
      {report && (
        <div className="mt-3 flex flex-col gap-2" data-testid="custody-check">
          <div className="flex flex-wrap items-center gap-2"><FileSearch aria-hidden="true" size={14} /><Badge vocab={CUSTODY_CHECK_DISPOSITION} value={report.disposition} context="Custody check" /><span className="text-[12px] text-ink-3">exit {report.exit_code} · verified: {String(report.verified)}</span></div>
          <p className="text-[12.5px] text-ink-2" data-testid="custody-check-scope">{report.scope}</p>
          <DataTable caption="Custody-check results" rows={report.checks} rowKey={(c) => c.id}
            columns={[
              { key: 'id', header: 'Check', rowHeader: true, render: (c) => <span className="font-mono text-[12px]">{c.id}</span> },
              { key: 'o', header: 'Outcome', render: (c) => <Badge vocab={CHECK_OUTCOME_CUSTODY} value={c.outcome} /> },
              { key: 'd', header: 'Detail', render: (c) => <span className="text-[12px]">{c.detail ?? '—'}</span> },
            ]} />
        </div>
      )}
    </Card>
  );
}
