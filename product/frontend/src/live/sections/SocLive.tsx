import { useState, type FormEvent } from 'react';
import { href } from '../../app/router';
import { Card } from '../../components/ui/Card';
import { Input, Select } from '../../components/ui/Input';
import { alertStates, type Alert, type AlertAction } from '../api/soc';
import { inventoryFor } from '../domain/inventory';
import { ActionResult, Button, LiveView, SectionHeader, errorText, useLive, useSession, useStore } from '../ui/core';

const inv = inventoryFor('DASH-06');
const sourcePattern = '[A-Za-z0-9][A-Za-z0-9._:@/+#|=\\-]{0,255}';
const incidentPattern = '[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}';
const uuidPattern = new RegExp(`^${incidentPattern}$`);
const categories = ['AUTHENTICATION', 'PRIVILEGE', 'CONFIGURATION', 'MALWARE', 'NETWORK', 'DATA_INTEGRITY',
  'EVIDENCE_TRUST', 'THREAT_INTELLIGENCE', 'OTHER'];
const priorities = ['P1', 'P2', 'P3', 'P4'];
const dispositions = ['TRUE_POSITIVE_RESOLVED', 'BENIGN_TRUE_POSITIVE', 'FALSE_POSITIVE', 'DUPLICATE',
  'INSUFFICIENT_EVIDENCE', 'ESCALATED_INCIDENT_RESOLVED'];
const options = (values: readonly string[]) => values.map((value) => ({ value, label: value }));

export function SocLive({ detail, params }: { detail: string | null; params: URLSearchParams }) {
  const store = useStore();
  const eventsAllowed = store.can('soc.event.read');
  const alertsAllowed = store.can('soc.alert.read');
  const events = eventsAllowed && (params.get('view') === 'events' || !alertsAllowed);
  const source = params.get('source') ?? '';
  const cursor = params.get('cursor') ?? undefined;
  const state = alertStates.find((value) => value === params.get('state'));
  const requestedRevision = Number(params.get('revision'));
  const revision = Number.isInteger(requestedRevision) && requestedRevision > 0 ? requestedRevision : undefined;
  const eventList = useLive(events && !detail && source ? `soc:events:${source}:${cursor ?? ''}` : null,
    (signal) => store.endpoints.listSocEvents(source, cursor, { signal }), { cache: false });
  const event = useLive(events && detail ? `soc:event:${detail}:${revision ?? ''}` : null,
    (signal) => store.endpoints.socEvent(detail!, revision, { signal }), { cache: false });
  const alertList = useLive(!events && alertsAllowed && !detail ? `soc:alerts:${state ?? ''}:${cursor ?? ''}` : null,
    (signal) => store.endpoints.listSocAlerts(state, cursor, { signal }), { cache: false });
  const alert = useLive(!events && alertsAllowed && detail ? `soc:alert:${detail}` : null,
    (signal) => store.endpoints.socAlert(detail!, { signal }), { cache: false });

  function submitSource(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const sourceInput = event.currentTarget.elements.namedItem('source');
    if (!(sourceInput instanceof HTMLInputElement)) return;
    const sourceId = sourceInput.value.trim();
    if (!new RegExp(`^${sourcePattern}$`).test(sourceId)) {
      sourceInput.setCustomValidity('Enter a valid source identifier.');
      sourceInput.reportValidity();
      return;
    }
    window.location.hash = href(inv.slug, null, { view: 'events', source: sourceId });
  }

  return <div className="flex flex-col gap-4">
    <SectionHeader inv={inv} />
    <nav aria-label="SOC records" className="flex gap-4 text-accent underline">
      {alertsAllowed && <a href={href(inv.slug)} aria-current={!events && !detail ? 'page' : undefined}>Alerts</a>}
      {eventsAllowed && <a href={href(inv.slug, null, { view: 'events', ...(source ? { source } : {}) })}
        aria-current={events && !detail ? 'page' : undefined}>Events</a>}
    </nav>
    {events && detail && <LiveView load={event} what="event revision" uniformDenial>{({ data }) =>
      <Card title={`Event ${data.event_id}`} subtitle={`Revision ${data.revision}`}>
        <p>Received <time dateTime={data.times.receipt_time}>{data.times.receipt_time}</time></p>
        <p>Parse state {data.parse_state}</p>
        <p>Uncertainty {data.uncertainty.level} {data.uncertainty.reasons.join(', ')}</p>
        <p className="break-all">Digest {data.digest}</p>
      </Card>}</LiveView>}
    {events && !detail && <>
      <form key={source} className="flex flex-wrap items-end gap-3" onSubmit={submitSource}>
        <label>Source ID<Input name="source" defaultValue={source} maxLength={256} required
          onInput={(event) => event.currentTarget.setCustomValidity('')} /></label>
        <Button type="submit">List events</Button>
      </form>
      {source && <LiveView load={eventList} what="events" empty={(result) => !result.data.items.length} uniformDenial>
        {({ data, next_cursor }) => <Card title="Current event revisions">
          <ul className="divide-y divide-line">{data.items.map((item) => <li className="break-all py-2" key={item.event_id}>
            <a className="text-accent underline" href={href(inv.slug, item.event_id, { view: 'events', source, revision: String(item.revision) })}>
              {item.event_id} · Revision {item.revision}
            </a> · {item.parse_state} · {item.times.receipt_time}
          </li>)}</ul>
          {next_cursor && <a className="text-accent underline" href={href(inv.slug, null, { view: 'events', source, cursor: next_cursor })}>Next page</a>}
        </Card>}
      </LiveView>}
    </>}
    {!events && alertsAllowed && detail && <LiveView load={alert} what="alert" uniformDenial>
      {({ data }) => <AlertRecord key={`${data.alert_id}:${data.revision}`} alert={data} reload={alert.reload} />}
    </LiveView>}
    {!events && alertsAllowed && !detail && <>
      <nav aria-label="Alert states" className="flex flex-wrap gap-3 text-accent underline">
        <a href={href(inv.slug)} aria-current={!state ? 'page' : undefined}>All states</a>
        {alertStates.map((value) => <a href={href(inv.slug, null, { state: value })} key={value}
          aria-current={state === value ? 'page' : undefined}>{value}</a>)}
      </nav>
      <LiveView load={alertList} what="alerts" empty={(result) => !result.data.items.length} uniformDenial>
        {({ data, next_cursor }) => <Card title="Alerts">
          <ul className="divide-y divide-line">{data.items.map((item) => <li className="break-all py-2" key={item.alert_id}>
            <a className="text-accent underline" href={href(inv.slug, item.alert_id)}>{item.rule_id} · {item.alert_id}</a>
            {' · '}{item.state}{' · Severity '}{item.severity}
          </li>)}</ul>
          {next_cursor && <a className="text-accent underline" href={href(inv.slug, null, { ...(state ? { state } : {}), cursor: next_cursor })}>Next page</a>}
        </Card>}
      </LiveView>
    </>}
  </div>;
}

const transitions: Record<AlertAction, { label: string; state: Alert['state'] }> = {
  triage: { label: 'Triage', state: 'TRIAGED' }, escalate: { label: 'Link to an incident', state: 'ESCALATED' },
  close: { label: 'Close', state: 'CLOSED' }, reopen: { label: 'Reopen', state: 'REOPENED' },
  retriage: { label: 'Return to triage', state: 'TRIAGED' },
};

function AlertRecord({ alert, reload }: { alert: Alert; reload: () => void }) {
  const store = useStore();
  const session = useSession();
  const [action, setAction] = useState<AlertAction | ''>('');
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const refs = [...new Map([...alert.events, ...alert.detections]
    .filter((ref) => uuidPattern.test(ref.ref_id) && /^sha256:[0-9a-f]{64}$/.test(ref.digest ?? '')
      && (ref.kind === 'DETECTION' || (['EVENT', 'EVIDENCE'].includes(ref.kind) && ref.version)))
    .map((ref) => [`${ref.kind}:${ref.ref_id}:${ref.version}`, ref])).values()];
  const enabled = (Object.keys(transitions) as AlertAction[]).filter((candidate) =>
    alert.allowed_transitions.includes(transitions[candidate].state)
    && (candidate !== 'triage' || (alert.state === 'OPEN' && refs.length > 0))
    && (candidate !== 'retriage' || alert.state === 'REOPENED')
    && (candidate !== 'reopen' || refs.length > 0)
    && (candidate !== 'close' || alert.state !== 'ESCALATED'));

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!action || !enabled.includes(action) || pending || !store.can('soc.alert.triage')) return;
    const form = new FormData(event.currentTarget);
    const reason = String(form.get('reason') ?? '').trim();
    if (!reason) return;
    const chosen = form.getAll('references').map((value) => refs[Number(value)]).filter((ref) => ref !== undefined);
    const body: Record<string, unknown> = { reason };
    if (action === 'triage') Object.assign(body, { scope_evidence: chosen, priority: form.get('priority'), category: form.get('category') });
    if (action === 'reopen') body.grounds = chosen;
    if (action === 'escalate') body.incident_id = form.get('incident');
    if (action === 'close') body.disposition = form.get('disposition');
    const epoch = session.epoch;
    setError(null);
    setPending(true);
    try {
      await store.endpoints.socAlertAction(alert.alert_id, action, body, alert.revision);
      if (store.state.epoch === epoch) reload();
    } catch (cause) {
      if (store.state.epoch === epoch) setError(errorText(cause));
    } finally {
      if (store.state.epoch === epoch) setPending(false);
    }
  }

  return <Card title={`Alert ${alert.alert_id}`} subtitle={`${alert.state} · Revision ${alert.revision}`}>
    <p>Severity {alert.severity}</p>
    <p>Uncertainty {alert.uncertainty.level} {alert.uncertainty.reasons.join(', ')}</p>
    <p>Rule {alert.rule.rule_id} · Version {alert.rule.rule_version} · Occurrences {alert.occurrences}</p>
    {alert.incident_id && <p>Linked incident {store.can('incident.read')
      ? <a className="text-accent underline" href={href('incident-management', alert.incident_id)}>{alert.incident_id}</a>
      : alert.incident_id}</p>}
    {alert.state === 'ESCALATED' && <p className="mt-2 text-sm">Closing this alert requires a recorded incident disposition. That action is available through the product API.</p>}
    {store.can('soc.alert.triage') && enabled.length > 0 && <form className="mt-4 flex max-w-xl flex-col gap-3" onSubmit={(event) => void submit(event)}>
      <label>Alert action<Select value={action} disabled={pending}
        onChange={(event) => setAction(enabled.find((item) => item === event.target.value) ?? '')}
        options={[{ value: '', label: 'Choose an action' }, ...enabled.map((item) => ({ value: item, label: transitions[item].label }))]} /></label>
      {action && <>
        {action === 'triage' && <>
          <label>Category<Select name="category" options={options(categories)} disabled={pending} /></label>
          <label>Priority<Select name="priority" options={options(priorities)} disabled={pending} /></label>
        </>}
        {(action === 'triage' || action === 'reopen') && <label>Exact references
          <Select name="references" multiple required disabled={pending} options={refs.map((ref, index) => ({ value: String(index),
            label: `${ref.kind} ${ref.ref_id}${ref.version ? ` · v${ref.version}` : ''}` }))} />
        </label>}
        {action === 'escalate' && <label>Incident UUID<Input name="incident" pattern={incidentPattern} required disabled={pending} /></label>}
        {action === 'close' && <label>Disposition<Select name="disposition" options={options(dispositions)} disabled={pending} /></label>}
        <label>Reason<Input name="reason" maxLength={2000} required disabled={pending} /></label>
        <Button type="submit" disabled={pending}>Apply alert action</Button>
      </>}
      <ActionResult result={error ? { tone: 'error', title: 'Alert action refused', body: error } : null} />
    </form>}
  </Card>;
}
