import { useState, type FormEvent } from 'react';
import { href } from '../../app/router';
import { Card } from '../../components/ui/Card';
import { Input, Select } from '../../components/ui/Input';
import { inventoryFor } from '../domain/inventory';
import { incidentStates, type Incident, type IncidentAction, type IncidentFilter } from '../api/incidents';
import { ActionResult, Button, LiveView, SectionHeader, errorText, useLive, useSession, useStore } from '../ui/core';

const INV = inventoryFor('DASH-05');
const MANAGE = 'incident.manage';
const APPROVE = 'incident.close.approve';
const actions: Record<IncidentAction, { label: string; permission: string; states: IncidentFilter[] }> = {
  triage: { label: 'Triage', permission: MANAGE, states: ['OPEN'] },
  investigate: { label: 'Start investigation', permission: MANAGE, states: ['TRIAGE'] },
  review: { label: 'Submit for review', permission: MANAGE, states: ['INVESTIGATING'] },
  hold: { label: 'Place on hold', permission: MANAGE, states: ['INVESTIGATING', 'REVIEW'] },
  resume: { label: 'Resume work', permission: MANAGE, states: ['HOLD'] },
  return: { label: 'Return for changes', permission: APPROVE, states: ['REVIEW'] },
  close: { label: 'Close incident', permission: APPROVE, states: ['REVIEW'] },
  'resume-after-reopen': { label: 'Resume investigation', permission: MANAGE, states: ['REOPENED'] },
};
const holdReasons = ['AWAITING_EVIDENCE', 'AWAITING_APPROVAL', 'AWAITING_EXTERNAL_DEPENDENCY'];
const dispositions = ['CONFIRMED_INCIDENT', 'NOT_AN_INCIDENT', 'UNDETERMINED_INSUFFICIENT_EVIDENCE', 'DUPLICATE_CASE'];
const uuidPattern = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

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
  const permitted = (Object.keys(actions) as IncidentAction[]).filter((key) =>
    actions[key].states.includes(record.state) && store.can(actions[key].permission));
  const action = selected && permitted.includes(selected) ? selected : '';

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!action || pending) return;
    const form = new FormData(event.currentTarget);
    const reason = String(form.get('reason') ?? '').trim();
    if (!reason) return;
    const fields: Record<string, unknown> = { reason };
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
            <label>Reason<Input name="reason" required maxLength={1000} disabled={pending} /></label>
            <Button type="submit" variant="primary" disabled={pending}>{pending ? 'Submitting…' : 'Apply action'}</Button>
          </>}
          <Button type="button" onClick={reload} disabled={pending}>Refresh incident</Button>
        </form>
      )}
    </Card>
  );
}
