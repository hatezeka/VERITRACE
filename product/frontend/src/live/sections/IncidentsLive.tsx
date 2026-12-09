import { useRef, useState, type FormEvent } from 'react';
import { href } from '../../app/router';
import { Card } from '../../components/ui/Card';
import { Input, Select } from '../../components/ui/Input';
import { inventoryFor } from '../domain/inventory';
import { incidentStates, type Incident, type IncidentAction, type IncidentFilter } from '../api/incidents';
import { ActionResult, Button, LiveView, SectionHeader, errorText, useLive, useSession, useStore } from '../ui/core';

const INV = inventoryFor('DASH-05');
const MANAGE = 'incident.manage';
const APPROVE = 'incident.close.approve';
const actions: Record<IncidentAction, { label: string; permission: string; states: readonly IncidentFilter[] }> = {
  triage: { label: 'Triage', permission: MANAGE, states: ['OPEN'] },
  investigate: { label: 'Start investigation', permission: MANAGE, states: ['TRIAGE'] },
  review: { label: 'Submit for review', permission: MANAGE, states: ['INVESTIGATING'] },
  hold: { label: 'Place on hold', permission: MANAGE, states: ['INVESTIGATING', 'REVIEW'] },
  resume: { label: 'Resume work', permission: MANAGE, states: ['HOLD'] },
  return: { label: 'Return for changes', permission: APPROVE, states: ['REVIEW'] },
  close: { label: 'Close incident', permission: APPROVE, states: ['REVIEW'] },
  'resume-after-reopen': { label: 'Resume investigation', permission: MANAGE, states: ['REOPENED'] },
  reopen: { label: 'Reopen incident', permission: MANAGE, states: ['CLOSED'] },
  evidence: { label: 'Link exact evidence', permission: MANAGE, states: incidentStates.filter((state) => state !== 'CLOSED') },
  finding: { label: 'Record finding', permission: 'incident.finding.prepare', states: ['INVESTIGATING'] },
  handoff: { label: 'Request custody handoff', permission: 'incident.finding.prepare', states: incidentStates },
  'handoff-decision': { label: 'Review custody handoff', permission: 'incident.handoff.review', states: incidentStates },
};
const holdReasons = ['AWAITING_EVIDENCE', 'AWAITING_APPROVAL', 'AWAITING_EXTERNAL_DEPENDENCY'];
const dispositions = ['CONFIRMED_INCIDENT', 'NOT_AN_INCIDENT', 'UNDETERMINED_INSUFFICIENT_EVIDENCE', 'DUPLICATE_CASE'];
const findingBases = ['OBSERVED', 'DETERMINISTIC_RESULT', 'INFERRED', 'HUMAN_CONCLUSION'];
const uncertaintyReasons = ['PARTIAL_INPUT', 'TIMING_UNQUALIFIED', 'COVERAGE_INCOMPLETE', 'COVERAGE_NOT_OBSERVABLE',
  'CTI_SOURCE_CLAIM', 'ASSET_UNRESOLVED', 'SOURCE_CONFLICT', 'STATISTICAL_SIGNAL', 'MISSING_FIELDS'];
const uuidPattern = /^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$/;
const textControl = 'block w-full rounded border border-line bg-surface-2 px-2 py-1.5 text-ink-1';

function exactReferences(input: FormDataEntryValue | null) {
  const lines = String(input ?? '').split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  if (lines.length > 100) throw new Error('Use no more than 100 evidence references.');
  return lines.map((line) => {
    const [kind, ref, version, digest, extra] = line.split(/\s+/);
    if (extra || (kind !== 'EVIDENCE' && kind !== 'EVENT') || !uuidPattern.test(ref ?? '')
      || !/^[1-9][0-9]{0,9}$/.test(version ?? '') || Number(version) > 2147483647
      || !/^sha256:[0-9a-f]{64}$/.test(digest ?? '')) {
      throw new Error('Each reference needs EVIDENCE or EVENT, a UUID, an exact version and a sha256 digest.');
    }
    return { kind, ref_id: ref, version, digest };
  });
}

export function IncidentsLive({ detail, params }: { detail: string | null; params: URLSearchParams }) {
  const store = useStore();
  const rawState = params.get('state');
  const state = incidentStates.find((value) => value === rawState);
  const cursor = params.get('cursor') ?? undefined;
  const list = useLive(detail ? null : `incident:list:${state ?? ''}:${cursor ?? ''}`,
    (signal) => store.endpoints.listIncidents(state, cursor, { signal }), { cache: false });
  const record = useLive(detail ? `incident:${detail}` : null,
    (signal) => store.endpoints.incident(detail!, { signal }), { cache: false });

  return (
    <div className="flex flex-col gap-4">
      <SectionHeader inv={INV} />
      {detail
        ? <>
          <a className="text-accent underline" href={href(INV.slug)}>Incident list</a>
          <LiveView load={record} what="incident" uniformDenial>
            {({ data }) => <IncidentCase key={data.incident_id} record={data} reload={record.reload} />}
          </LiveView>
        </>
        : <>
          <nav aria-label="Incident status" className="flex flex-wrap gap-3">
            <a className="text-accent underline" href={href(INV.slug)} aria-current={!state ? 'page' : undefined}>All states</a>
            {incidentStates.map((value) => (
              <a className="text-accent underline" key={value} href={href(INV.slug, null, { state: value })}
                aria-current={state === value ? 'page' : undefined}>{value}</a>
            ))}
          </nav>
          <LiveView load={list} what="incidents" empty={(page) => page.data.items.length === 0} uniformDenial>
            {(page) => (
              <Card title="Incidents">
                <ul className="divide-y divide-line">
                  {page.data.items.map((incident) => (
                    <li key={incident.incident_id} className="flex flex-wrap items-center justify-between gap-2 py-3">
                      <a className="font-medium text-accent underline" href={href(INV.slug, incident.incident_id)}>{incident.title}</a>
                      <span>{incident.state} · Case revision {incident.case_revision}</span>
                    </li>
                  ))}
                </ul>
                {page.next_cursor && <a className="text-accent underline"
                  href={href(INV.slug, null, { ...(state ? { state } : {}), cursor: page.next_cursor })}>Next page</a>}
              </Card>
            )}
          </LiveView>
        </>}
    </div>
  );
}

function IncidentCase({ record, reload }: { record: Incident; reload: () => void }) {
  const store = useStore();
  const session = useSession();
  const [selected, setSelected] = useState<IncidentAction | ''>('');
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<{ tone: 'error' | 'success'; title: string; body: string } | null>(null);
  const eligibleEvidence = record.evidence.filter((ref) => (ref.kind === 'EVIDENCE' || ref.kind === 'EVENT') && ref.version && ref.digest);
  const principalId = session.principal?.principal_id;
  const pendingHandoffs = record.handoffs.filter((handoff) =>
    handoff.state === 'PENDING_CUSTODIAL_APPROVAL' && handoff.requested_by !== principalId && handoff.recipient !== principalId);
  const permitted = (Object.keys(actions) as IncidentAction[]).filter((key) =>
    actions[key].states.includes(record.state) && store.can(actions[key].permission)
    && (key !== 'handoff' || eligibleEvidence.length > 0)
    && (key !== 'handoff-decision' || pendingHandoffs.length > 0));
  const action = selected && permitted.includes(selected) ? selected : '';
  const takesReason = action !== 'evidence' && action !== 'finding' && action !== 'handoff';

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!action || pending) return;
    const form = new FormData(event.currentTarget);
    const reason = String(form.get('reason') ?? '').trim();
    if (takesReason && !reason) return;
    const fields: Record<string, unknown> = takesReason ? { reason } : {};
    if (action === 'triage') {
      const assignees = String(form.get('assignees') ?? '').split(',').map((identity) => identity.trim());
      if (assignees.some((identity) => !uuidPattern.test(identity))) {
        setMessage({ tone: 'error', title: 'Invalid assignee', body: 'Enter comma-separated principal UUIDs.' });
        return;
      }
      fields.assignees = assignees;
    }
    if (action === 'hold') fields.hold_reason = form.get('hold_reason');
    if (action === 'close') fields.disposition = form.get('disposition');
    if (action === 'resume') fields.to = record.hold?.from === 'REVIEW' ? 'REVIEW' : 'INVESTIGATING';
    try {
      if (action === 'evidence') fields.refs = exactReferences(form.get('references'));
      if (action === 'reopen') fields.grounds = exactReferences(form.get('references'));
      if (action === 'finding') {
        fields.statement = String(form.get('statement') ?? '').trim();
        fields.basis = form.get('basis');
        fields.evidence = exactReferences(form.get('references'));
        fields.uncertainty_reasons = form.getAll('uncertainty');
        if (form.get('supersedes')) fields.supersedes = form.get('supersedes');
      }
      if (action === 'handoff') {
        const recipient = String(form.get('recipient') ?? '').trim().toLowerCase();
        if (!uuidPattern.test(recipient) || recipient === principalId) {
          throw new Error('Enter the principal UUID of a different authorized custody holder in this tenant.');
        }
        fields.recipient = recipient;
        fields.purpose = String(form.get('purpose') ?? '').trim();
        fields.evidence = form.getAll('handoff_evidence').map((value) => eligibleEvidence[Number(value)]);
      }
      if (action === 'handoff-decision') {
        fields.handoff_id = form.get('handoff');
        fields.approve = form.get('decision') === 'approve';
      }
    } catch (error) {
      setMessage({ tone: 'error', title: 'Invalid incident action', body: errorText(error) });
      return;
    }
    const epoch = session.epoch;
    setPending(true);
    setMessage(null);
    try {
      const data = await store.endpoints.incidentAction(record.incident_id, action, fields, record.revision);
      if (store.state.epoch !== epoch) return;
      setMessage({ tone: 'success', title: 'Incident updated', body: `${data.state} · Revision ${data.revision}` });
      setSelected('');
      reload();
    } catch (error) {
      if (store.state.epoch !== epoch) return;
      setMessage({ tone: 'error', title: 'Incident action refused', body: errorText(error) });
    } finally {
      if (store.state.epoch === epoch) setPending(false);
    }
  }

  return (
    <Card title={record.title} subtitle={`${record.state} · Case revision ${record.case_revision}`}>
      <p className="text-sm">Record revision {record.revision}</p>
      {record.assignees.length > 0 && <p className="break-all text-sm">Assignees {record.assignees.join(', ')}</p>}
      <p className="text-sm">Evidence references {record.evidence.length}</p>
      {record.findings.length > 0 && <ul aria-label="Findings" className="my-2 list-disc pl-5">
        {record.findings.map((finding) => <li key={`${finding.finding_id}:${finding.version}`}>
          {finding.statement} · {finding.basis} · {finding.review_status}
        </li>)}
      </ul>}
      {record.handoffs.length > 0 && <ul aria-label="Custody handoff requests" className="my-2 list-disc pl-5">
        {record.handoffs.map((handoff) => <li key={handoff.handoff_id}>
          {handoff.purpose} · {handoff.state}
          <p className="break-all text-sm">Recipient {handoff.recipient}</p>
          {Boolean(handoff.custody?.length) && <ul aria-label="Linked custody actions" className="ml-4 list-disc text-sm">
            {handoff.custody?.map((action) => <li key={action.action_id} className="break-all">
              Evidence {action.evidence_id} · Action {action.action_id} · {action.state ?? 'State unavailable'}
            </li>)}
          </ul>}
          {handoff.state === 'APPROVED_PENDING_CUSTODY_TRANSFER' && store.can('custody.request') && store.can('custody.read')
            && <HandoffCustody incidentId={record.incident_id} handoff={handoff} reload={reload} />}
        </li>)}
      </ul>}
      <ActionResult result={message} />
      {permitted.length > 0 && (
        <form onSubmit={(event) => void submit(event)} className="mt-4 flex max-w-xl flex-col gap-3">
          <label>Incident action
            <Select value={action} onChange={(event) => {
              const value = permitted.find((key) => key === event.currentTarget.value);
              setSelected(value ?? '');
            }} disabled={pending} options={[{ value: '', label: 'Select an action' },
              ...permitted.map((key) => ({ value: key, label: actions[key].label }))]} />
          </label>
          {action && <>
            {action === 'triage' && <label>Assignee principal UUIDs<Input name="assignees" required disabled={pending} /></label>}
            {action === 'hold' && <label>Hold reason
              <Select name="hold_reason" required disabled={pending}
                options={holdReasons.map((value) => ({ value, label: value }))} />
            </label>}
            {action === 'close' && <label>Disposition
              <Select name="disposition" required disabled={pending}
                options={dispositions.map((value) => ({ value, label: value }))} />
            </label>}
            {takesReason && <label>Reason<Input name="reason" required maxLength={1000} disabled={pending} /></label>}
            {(action === 'evidence' || action === 'reopen' || action === 'finding') &&
              <label>Exact evidence references
                <span className="block text-sm text-ink-2">One per line in the form EVIDENCE or EVENT, UUID, version, sha256 digest. Separate fields with spaces.</span>
                <textarea name="references" className={textControl} rows={3} required={action !== 'finding'} disabled={pending} />
              </label>}
            {action === 'finding' && <>
              <label>Statement<textarea name="statement" className={textControl} required maxLength={4000} disabled={pending} /></label>
              <label>Basis<Select name="basis" options={findingBases.map((value) => ({ value, label: value }))} disabled={pending} /></label>
              <label>Uncertainty reasons<Select name="uncertainty" multiple
                options={uncertaintyReasons.map((value) => ({ value, label: value }))} disabled={pending} /></label>
              {record.findings.length > 0 && <label>Supersedes
                <Select name="supersedes" disabled={pending} options={[{ value: '', label: 'New finding' },
                  ...[...new Map(record.findings.map((finding) => [finding.finding_id, finding])).values()]
                    .map((finding) => ({ value: finding.finding_id, label: finding.statement }))]} />
              </label>}
            </>}
            {action === 'handoff' && <>
              <label>Recipient principal UUID
                <span className="block text-sm text-ink-2">Choose an active tenant member authorized to receive custody.</span>
                <Input name="recipient" required pattern={uuidPattern.source} maxLength={36} disabled={pending} />
              </label>
              <label>Handoff purpose<Input name="purpose" required maxLength={1000} disabled={pending} /></label>
              <label>References already linked to this case
                <Select name="handoff_evidence" multiple required disabled={pending}
                  options={eligibleEvidence.map((ref, index) => ({ value: String(index), label: `${ref.kind} ${ref.ref_id} · v${ref.version}` }))} />
              </label>
            </>}
            {action === 'handoff-decision' && <>
              <label>Pending handoff
                <Select name="handoff" required disabled={pending}
                  options={pendingHandoffs.map((handoff) => ({ value: handoff.handoff_id, label: handoff.purpose }))} />
              </label>
              <label>Custody decision
                <Select name="decision" required disabled={pending}
                  options={[{ value: '', label: 'Choose a decision' }, { value: 'approve', label: 'Approve request' },
                    { value: 'decline', label: 'Decline request' }]} />
              </label>
            </>}
            <Button type="submit" variant="primary" disabled={pending}>{pending ? 'Submitting…' : 'Apply action'}</Button>
          </>}
          <Button type="button" onClick={reload} disabled={pending}>Refresh incident</Button>
        </form>
      )}
    </Card>
  );
}

function HandoffCustody({ incidentId, handoff, reload }: {
  incidentId: string; handoff: Incident['handoffs'][number]; reload: () => void;
}) {
  const store = useStore();
  const session = useSession();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<{ tone: 'error' | 'success'; title: string; body: string } | null>(null);
  const retry = useRef<{ evidenceId: string; reason: string; predecessor: string; key: string } | null>(null);
  const alreadyLinked = new Set((handoff.custody ?? [])
    .filter((action) => action.state !== 'REJECTED')
    .map((action) => action.evidence_id));
  const evidence = handoff.evidence.filter((item) => item.kind === 'EVIDENCE' && !alreadyLinked.has(item.ref_id));
  if (evidence.length === 0) return null;

  async function propose(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const form = new FormData(event.currentTarget);
    const evidenceId = String(form.get('evidence'));
    const reason = String(form.get('custody_reason') ?? '').trim();
    if (!reason || !evidence.some((item) => item.ref_id === evidenceId)) return;
    const epoch = session.epoch;
    setPending(true);
    setMessage(null);
    try {
      if (retry.current?.evidenceId !== evidenceId || retry.current.reason !== reason) {
        const chain = await store.endpoints.custodySummary(evidenceId);
        if (store.state.epoch !== epoch) return;
        if (chain.chain_state !== 'OPEN' || !chain.head_action_id || chain.evidence_id !== evidenceId) {
          throw new Error('This evidence requires an open custody chain before the handover can be proposed.');
        }
        const key = Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, '0')).join('');
        retry.current = { evidenceId, reason, predecessor: chain.head_action_id, key };
      }
      const body = { evidence_id: evidenceId, expected_predecessor_id: retry.current.predecessor, reason };
      const { data } = await store.endpoints.proposeHandoffCustody(incidentId, handoff.handoff_id, body, retry.current.key);
      if (store.state.epoch !== epoch) return;
      setMessage({ tone: 'success', title: 'Custody proposal recorded', body: data.data.state });
      reload();
    } catch (error) {
      if (store.state.epoch === epoch) setMessage({ tone: 'error', title: 'Custody proposal refused', body: errorText(error) });
    } finally {
      if (store.state.epoch === epoch) setPending(false);
    }
  }

  return <details className="my-2">
    <summary className="cursor-pointer text-accent">Propose custody handover</summary>
    <form onSubmit={(event) => void propose(event)} className="my-2 flex max-w-xl flex-col gap-2">
      <p className="text-sm">The current custody holder proposes the handover. A separate custodian approves it and the recipient records it.</p>
      <label>Evidence in this handoff
        <Select name="evidence" required disabled={pending} options={[{ value: '', label: 'Select evidence' },
          ...evidence.map((item) => ({ value: item.ref_id, label: `${item.ref_id} · v${item.version}` }))]} />
      </label>
      <label>Custody proposal reason<Input name="custody_reason" required maxLength={1000} disabled={pending} /></label>
      <Button type="submit" variant="primary" disabled={pending}>{pending ? 'Submitting…' : 'Submit custody proposal'}</Button>
      <ActionResult result={message} />
    </form>
  </details>;
}
