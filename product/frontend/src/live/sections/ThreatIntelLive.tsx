import { useState, type FormEvent, type ReactNode } from 'react';
import { href } from '../../app/router';
import { Card } from '../../components/ui/Card';
import { Input } from '../../components/ui/Input';
import type { AudienceGrant, IndicatorMatch, IndicatorVersion, Reconciliation } from '../api/cti';
import { inventoryFor } from '../domain/inventory';
import { ActionResult, Button, LiveView, SectionHeader, errorText, useLive, useSession, useStore } from '../ui/core';

const inv = inventoryFor('DASH-07');
const uuid = '[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}';

function link(view: string, query: Record<string, string> = {}) {
  return href(inv.slug, null, { view, ...query });
}

function Lookup({ label, field, view, value, maxLength, pattern }: {
  label: string; field: string; view: string; value: string; maxLength: number; pattern?: string;
}) {
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const entered = String(new FormData(event.currentTarget).get(field) ?? '').trim();
    if (entered) window.location.hash = link(view, { [field]: entered });
  }
  return <form onSubmit={submit} className="flex flex-wrap items-end gap-3">
    <label>{label}<Input name={field} defaultValue={value} maxLength={maxLength} pattern={pattern} required /></label>
    <Button type="submit">Look up</Button>
  </form>;
}

function useMutation() {
  const store = useStore();
  const session = useSession();
  const [pending, setPending] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  async function run<T>(operation: () => Promise<T>, apply: (value: T) => void) {
    if (pending) return;
    const epoch = session.epoch;
    setPending(true);
    setFailure(null);
    try {
      const result = await operation();
      if (epoch === store.state.epoch) apply(result);
    } catch (error) {
      if (epoch === store.state.epoch) setFailure(errorText(error));
    } finally {
      if (epoch === store.state.epoch) setPending(false);
    }
  }
  return { run, pending, result: <ActionResult result={failure ? { tone: 'error', title: 'Request refused', body: failure } : null} /> };
}

export function ThreatIntelLive({ params }: { detail: string | null; params: URLSearchParams }) {
  const store = useStore();
  const tabs: { key: string; name: string; visible: boolean; panel: () => ReactNode }[] = [
    { key: 'matches', name: 'Matches', visible: store.can('cti.match.read'), panel: () => <Matches params={params} /> },
    { key: 'version', name: 'STIX versions', visible: store.can('cti.read'), panel: () => <Versions params={params} /> },
    { key: 'grants', name: 'Internal audience', visible: store.can('bcbcti.audience.read'), panel: () => <Grants params={params} /> },
    { key: 'tracking', name: 'BCBCTI observations', visible: store.can('bcbcti.read'), panel: () => <Tracking params={params} /> },
  ];
  const visible = tabs.filter((tab) => tab.visible);
  const active = visible.find((tab) => tab.key === params.get('view')) ?? visible[0];
  return <div className="flex flex-col gap-4">
    <SectionHeader inv={inv} />
    <nav aria-label="Threat intelligence views" className="flex flex-wrap gap-3 text-accent underline">
      {visible.map((tab) => <a key={tab.key} href={link(tab.key)} aria-current={tab.key === active?.key ? 'page' : undefined}>{tab.name}</a>)}
    </nav>
    {active?.panel()}
  </div>;
}

function MatchInfo({ match }: { match: IndicatorMatch }) {
  const value = match.observable.value.value;
  return <>
    <p>{match.classification} · Source {match.source_id}</p>
    <p className="break-all">{match.observable.type} {typeof value === 'string' || typeof value === 'number' ? value : 'Value unavailable'}</p>
    <p>Event time <time dateTime={match.event_time}>{match.event_time}</time></p>
    <p>Uncertainty {match.uncertainty.level} {match.uncertainty.reasons.join(', ')}</p>
  </>;
}

function Matches({ params }: { params: URLSearchParams }) {
  const store = useStore();
  const match = params.get('match');
  const cursor = params.get('cursor') ?? undefined;
  const page = useLive(!match ? `cti:matches:${cursor ?? ''}` : null,
    (signal) => store.endpoints.ctiMatches(cursor, { signal }), { cache: false });
  const detail = useLive(match ? `cti:match:${match}` : null,
    (signal) => store.endpoints.ctiMatch(match!, { signal }), { cache: false });
  if (match) return <LiveView load={detail} what="intelligence match" uniformDenial>
    {({ data }) => <Card title={`Intelligence match ${data.match_id}`}>
      <MatchInfo match={data} /><p className="break-words">{data.explanation}</p>
      <p>Indicator match. Independent incident review is required to establish compromise.</p>
    </Card>}
  </LiveView>;
  return <LiveView load={page} what="authorized matches" empty={(response) => !response.data.items.length} uniformDenial>
    {({ data, next_cursor }) => <Card title="Authorized matches">
      <ul className="divide-y divide-line">{data.items.map((item) => <li key={item.match_id} className="py-2">
        <a href={link('matches', { match: item.match_id })} className="break-all text-accent underline">{item.match_id}</a>
        <MatchInfo match={item} />
      </li>)}</ul>
      {next_cursor && <a href={link('matches', { cursor: next_cursor })} className="text-accent underline">Next page</a>}
    </Card>}
  </LiveView>;
}

function Versions({ params }: { params: URLSearchParams }) {
  const store = useStore();
  const key = params.get('key') ?? '';
  const version = useLive(key ? `cti:version:${key}` : null, (signal) => store.endpoints.ctiVersion(key, { signal }), { cache: false });
  return <>
    <Lookup key={key} label="Exact collection, STIX ID and version key" field="key" view="version" value={key} maxLength={450} />
    {key && <LiveView load={version} what="STIX version" uniformDenial>{({ data, missing_parts }) =>
      <VersionRecord key={`${data.key}:${data.revision}`} record={data} missing={missing_parts} reload={version.reload} />
    }</LiveView>}
  </>;
}

function VersionRecord({ record, missing, reload }: { record: IndicatorVersion; missing: string[] | null; reload: () => void }) {
  const store = useStore();
  const session = useSession();
  const update = useMutation();
  const reconciliation = useMutation();
  const [binding, setBinding] = useState<Reconciliation | null>(null);
  const author = record.history.find((event) => event.from === 'RECEIVED' && event.to === 'ACCEPTED')?.actor;
  const action = record.state === 'ACCEPTED' && !record.activation && author !== session.principal?.principal_id && store.can('cti.activate')
    ? 'activate' : record.state === 'ACTIVE' && store.can('cti.revoke') ? 'revoke' : null;

  function transition(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!action) return;
    const form = new FormData(event.currentTarget);
    const reason = String(form.get('reason') ?? '').trim();
    const policy = String(form.get('policy') ?? '').trim();
    if (!reason || (action === 'activate' && !policy)) return;
    void update.run(() => store.endpoints.ctiAction(record.key, action, { reason, expected_revision: record.revision,
      ...(action === 'activate' ? { policy_ref: policy } : {}) }), reload);
  }

  function reconcile(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const collection = String(new FormData(event.currentTarget).get('upstream') ?? '').trim();
    if (!collection) return;
    setBinding(null);
    void reconciliation.run(() => store.endpoints.bcbctiReconcile(record.key, collection), (response) => setBinding(response.data.data));
  }

  return <Card title={record.stix_id} subtitle={`${record.state} · Revision ${record.revision}`}>
    <p className="break-all">Version {record.version} · {record.digest}</p>
    {missing?.length ? <p>Unavailable {missing.join(', ')}</p> : null}
    {record.activation && <p>Activation blocked · {record.activation.reason}</p>}
    {action && <form onSubmit={transition} className="my-3 flex max-w-xl flex-col gap-2">
      {action === 'activate' && <label>Policy reference<Input name="policy" maxLength={256} required disabled={update.pending} /></label>}
      <label>Decision reason<Input name="reason" maxLength={1000} required disabled={update.pending} /></label>
      <Button type="submit" disabled={update.pending}>{action === 'activate' ? 'Activate version' : 'Revoke version'}</Button>
    </form>}
    {update.result}
    {store.can('bcbcti.read') && <form onSubmit={reconcile} className="my-3 flex max-w-xl flex-col gap-2">
      <label>Upstream collection ID<Input name="upstream" maxLength={256} required disabled={reconciliation.pending} /></label>
      <Button type="submit" disabled={reconciliation.pending}>Observe manifest and artifact</Button>
    </form>}
    {reconciliation.result}
    {binding && <div aria-label="BCBCTI reconciliation" className="my-2">
      <p>Upstream {binding.upstream_kind} · Manifest {binding.manifest_completeness}</p>
      <p>Exact version association {binding.binding.binding} {binding.binding.reason}</p>
      <p>Artifact checksum {binding.artifact?.result ?? 'Unavailable'} {binding.artifact?.reason}</p>
      <p>External TAR proof requires independent Registry and chain verification.</p>
    </div>}
  </Card>;
}

function Grants({ params }: { params: URLSearchParams }) {
  const store = useStore();
  const session = useSession();
  const collection = params.get('collection') ?? '';
  const grantChange = useMutation();
  const page = useLive(collection ? `cti:grants:${collection}` : null,
    (signal) => store.endpoints.ctiGrants(collection, { signal }), { cache: false });
  const principal = session.principal?.principal_id;

  function request(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const audience = String(new FormData(event.currentTarget).get('audience') ?? '').trim().toLowerCase();
    if (!audience || audience === principal) return;
    void grantChange.run(() => store.endpoints.ctiRequestGrant(collection, audience), page.reload);
  }

  function decide(grant: AudienceGrant, action: 'approve' | 'decline' | 'revoke') {
    void grantChange.run(() => store.endpoints.ctiDecideGrant(grant.grant_id, action, grant.revision), page.reload);
  }

  return <>
    <Lookup key={collection} label="Collection ID" field="collection" view="grants" value={collection} maxLength={256} />
    {collection && <LiveView load={page} what="audience grants" uniformDenial>{({ data }) => <Card title="Internal audience grants">
      {store.can('bcbcti.audience.request') && <form onSubmit={request} className="mb-3 flex flex-wrap items-end gap-3">
        <label>Audience principal UUID<Input name="audience" required pattern={uuid} disabled={grantChange.pending} /></label>
        <Button type="submit" disabled={grantChange.pending}>Request visibility grant</Button>
      </form>}
      {data.items.length === 0 && <p>No visible audience grants.</p>}
      <ul className="divide-y divide-line">{data.items.map((grant) => {
        const reviewer = store.can('bcbcti.audience.approve');
        const independent = reviewer && principal !== grant.requested_by && principal !== grant.audience_id;
        const canRevoke = grant.requested_by === principal ? store.can('bcbcti.audience.request') : reviewer;
        return <li key={grant.grant_id} className="flex flex-wrap items-center gap-2 py-2">
          <span className="break-all">{grant.audience_id} · {grant.state} · Revision {grant.revision}</span>
          {grant.state === 'PENDING' && independent && <>
            <Button type="button" disabled={grantChange.pending} onClick={() => decide(grant, 'approve')}>Approve</Button>
            <Button type="button" disabled={grantChange.pending} onClick={() => decide(grant, 'decline')}>Decline</Button>
          </>}
          {grant.state === 'ACTIVE' && canRevoke && <Button type="button" disabled={grantChange.pending}
            onClick={() => decide(grant, 'revoke')}>Revoke</Button>}
        </li>;
      })}</ul>
    </Card>}</LiveView>}
    {grantChange.result}
  </>;
}

function Tracking({ params }: { params: URLSearchParams }) {
  const store = useStore();
  const action = useMutation();
  const tracking = params.get('tracking') ?? '';
  const cursor = params.get('cursor') ?? undefined;
  const page = useLive(tracking ? `cti:tracking:${tracking}:${cursor ?? ''}` : null,
    (signal) => store.endpoints.bcbctiTracking(tracking, cursor, { signal }), { cache: false });

  function observe(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const status = String(new FormData(event.currentTarget).get('status') ?? '').trim();
    if (!status) return;
    void action.run(() => store.endpoints.bcbctiObserve(status), (response) => {
      window.location.hash = link('tracking', { tracking: response.data.data.tracking_id });
      page.reload();
    });
  }

  return <>
    <Lookup key={tracking} label="Tracking UUID" field="tracking" view="tracking" value={tracking} maxLength={36} pattern={uuid} />
    {store.can('bcbcti.status.execute') && <form onSubmit={observe} className="flex flex-wrap items-end gap-3">
      <label>Upstream status ID<Input name="status" required maxLength={256} disabled={action.pending} /></label>
      <Button type="submit" disabled={action.pending}>Observe read-only status</Button>
    </form>}
    {action.result}
    {tracking && <LiveView load={page} what="BCBCTI observations" uniformDenial>{({ data, next_cursor, missing_parts }) =>
      <Card title="Retained BCBCTI observations">
        <p>Upstream status observations. External TAR proof requires separate verification.</p>
        {missing_parts?.length ? <p>Unavailable {missing_parts.join(', ')}</p> : null}
        <ul className="divide-y divide-line">{data.observations.map((item) => <li key={item.seq} className="break-words py-2">
          Observation {item.seq} · {item.upstream_kind} · {item.aggregate} · {item.observed_at}
          {item.http_status ? ` · HTTP ${item.http_status}` : ''}
        </li>)}</ul>
        {next_cursor && <a href={link('tracking', { tracking, cursor: next_cursor })} className="text-accent underline">Next page</a>}
      </Card>
    }</LiveView>}
  </>;
}
