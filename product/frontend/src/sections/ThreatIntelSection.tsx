/**
 * DASH-07 Threat Intelligence (M16, M17; CAP-16-01/02/03, CAP-17-02; SM-10, SM-11) over SYNTHETIC
 * fixtures. Local CTI and remote (BCBCTI) sharing status load separately. No TAXII, BCBCTI, MITRE or
 * NVD connection exists. Indicator values are reserved documentation values shown as inert text;
 * they are never linked, resolved, fetched or executed. Co-occurrence never creates a relationship.
 */
import { ArrowLeft, ShieldHalf } from 'lucide-react';
import { useApp } from '../app/AppContext';
import { useView } from '../app/useView';
import { href, navigate, type Route } from '../app/router';
import { ViewStates } from '../components/ViewStates';
import { Card } from '../components/ui/Card';
import { DataTable } from '../components/ui/DataTable';
import { FilterBar } from '../components/ui/FilterBar';
import { SearchInput, Select } from '../components/ui/Input';
import { FormField } from '../components/ui/FormField';
import { Alert } from '../components/ui/Alert';
import { SyntheticBadge } from '../components/ui/StatusBadge';
import { KeyValue, TokenBadge } from '../components/forensic/Forensic';
import { FactorList, GuardedStateBadge, InertIndicator, RefusedClaimNote, SyntheticBoundary, ValueBasisChip, ViewNav } from '../components/a03/A03';
import { AVAILABILITY, EXTERNAL_BINDING, CTI_ASSERTION_KIND, CTI_QUALITY_LABEL, CTI_STATE, FACTOR_STATE, INDICATOR_DISPOSITION, SHARE_STATE, parseToken } from '../domain/a03';
import type { CtiObjectVM, CtiQuery, CtiSharingVM } from '../domain/a03ViewModels';
import { FIXTURE_NOW } from '../data/adapters/synthetic/fixtures';
import { A03_CAPS, hasA03Projection } from '../domain/a03Capabilities';

const SLUG = 'threat-intelligence';
const TYPES = ['IPV4', 'DOMAIN', 'URL', 'EMAIL', 'SHA256', 'CVE', 'RELATIONSHIP'];
const LIST_KEYS = ['view', 'q', 'collection', 'type', 'state', 'quality', 'freshness', 'incident', 'sharing'];

export function ctiQueryFromParams(p: URLSearchParams): CtiQuery {
  const allowed = (v: string | null, list: readonly string[]) => (v && list.includes(v) ? v : '');
  return {
    text: (p.get('q') ?? '').slice(0, 200),
    collection: allowed(p.get('collection'), ['COL-SYN-PRIVATE-ALPHA', 'COL-SYN-PRIVATE-BRAVO']),
    type: allowed(p.get('type'), TYPES),
    state: allowed(p.get('state'), [...CTI_STATE.values, 'UNRECOGNISED']),
    quality: allowed(p.get('quality'), FACTOR_STATE.values),
    freshness: allowed(p.get('freshness'), ['FRESH', 'EXPIRED', 'UNKNOWN']),
    incident: (p.get('incident') ?? '').match(/^INC-[A-Z0-9-]{3,40}$/)?.[0] ?? '',
    sharing: allowed(p.get('sharing'), [...SHARE_STATE.values, 'NONE']),
  };
}
const toParams = (q: CtiQuery, view: string): Record<string, string> => ({ view, q: q.text, collection: q.collection, type: q.type, state: q.state, quality: q.quality, freshness: q.freshness, incident: q.incident, sharing: q.sharing });

function freshness(c: CtiObjectVM): { label: string; kind: 'FRESH' | 'EXPIRED' | 'UNKNOWN' } {
  if (!c.validUntil) return { label: 'Validity unknown', kind: 'UNKNOWN' };
  const hours = Math.round((Date.parse(c.validUntil) - Date.parse(FIXTURE_NOW)) / 3600_000);
  return hours > 0 ? { label: `Valid for ${hours} h more`, kind: 'FRESH' } : { label: `Expired ${-hours} h ago`, kind: 'EXPIRED' };
}

function SharingPanel({ filterKey }: { filterKey?: string }) {
  const { adapter, scope, scenario } = useApp();
  const [result, reload] = useView(() => adapter.getCtiSharing(scope), [adapter, scope.actorId, scope.tenantId, scenario]);
  return (
    <div className="flex flex-col gap-2" data-testid="sharing-panel">
      <p className="text-xs text-ink-2">Remote exchange status loads separately from local CTI. No BCBCTI or TAXII connection exists; every state below is fixture-declared, and nothing was sent.</p>
      <ViewStates result={result} reload={reload} deniedCapabilities={[...A03_CAPS.ctiSharing]} emptyTitle="No shared or status entries in the approved scope" loadingLabel="Loading exchange status (separate from local CTI)">
        {(s: CtiSharingVM) => {
          const items = filterKey ? s.items.filter((i) => `${i.ctiId}@${i.version}` === filterKey) : s.items;
          return (
            <div className="flex flex-col gap-3">
              <p className="flex flex-wrap items-center gap-2 text-xs text-ink-2">BCBCTI integration: <TokenBadge vocab={AVAILABILITY} value={s.integration} context="BCBCTI integration" /> · last observation {s.lastObserved ?? 'never'}</p>
              {items.length === 0 ? <p className="text-xs text-ink-3" data-testid="no-sharing-entry">No sharing or status entry exists for this item in the approved scope.</p> : (
                <ul className="flex flex-col gap-2">
                  {items.map((i) => (
                    <li key={`${i.ctiId}@${i.version}`} className="flex flex-col gap-1 rounded-md border border-line px-3 py-2 text-xs" data-share-item={`${i.ctiId}@${i.version}`}>
                      <span className="flex flex-wrap items-center gap-2">
                        <a className="mono text-accent hover:underline" href={href(SLUG, i.ctiId, { v: String(i.version) })}>{i.ctiId}@{i.version}</a>
                        <GuardedStateBadge vocab={SHARE_STATE} state={i.state} basis={i.basis} context="Sharing state (SM-11)" />
                        <ValueBasisChip basis={i.basis} />
                      </span>
                      <RefusedClaimNote state={i.state} basis={i.basis} />
                      <span className="flex flex-wrap gap-x-4 gap-y-1 text-ink-2">
                        <span>Status ref: <span className="mono">{i.statusRef ?? '—'}</span></span>
                        <span>TAR: <span className="mono">{i.tarRef.urn ?? '—'}</span>{i.tarRef.version !== null ? ` v${i.tarRef.version}` : ''} · <GuardedStateBadge vocab={EXTERNAL_BINDING} state={i.tarRef.state} basis={i.basis} context="TAR binding" /></span>
                        <span>Manifest: <GuardedStateBadge vocab={EXTERNAL_BINDING} state={i.manifest} basis={i.basis} context="Manifest" /></span>
                        <span>Chain: <GuardedStateBadge vocab={EXTERNAL_BINDING} state={i.chain} basis={i.basis} context="Chain" /></span>
                      </span>
                      <ol className="flex flex-col gap-0.5">{i.history.map((h, k) => <li key={k} className="text-ink-3">{h.at} · {String(h.state)} · {h.note}</li>)}</ol>
                      <span className="text-ink-2">{i.note}</span>
                    </li>
                  ))}
                </ul>
              )}
              <Card title="Published BCBCTI findings (genuine evidence, cited)" level={3}>
                <ul className="flex flex-col gap-1 text-xs" data-testid="published-findings">
                  {s.publishedFindings.map((f) => <li key={f.id} className="text-ink-2"><span className="mono text-ink-1">{f.id}</span> — {f.text} <span className="text-ink-3">({f.source})</span></li>)}
                </ul>
              </Card>
            </div>
          );
        }}
      </ViewStates>
    </div>
  );
}

function CtiList({ route }: { route: Route }) {
  const { adapter, scope, scenario } = useApp();
  const query = ctiQueryFromParams(route.params);
  const view = route.params.get('view') === 'sharing' ? 'sharing' : 'indicators';
  const canLocal = hasA03Projection(scope.actorId, A03_CAPS.cti);
  const canShare = hasA03Projection(scope.actorId, A03_CAPS.ctiSharing);
  const effective = view === 'indicators' && !canLocal && canShare ? 'sharing' : view;
  const [result, reload] = useView(() => adapter.listCti(scope, query), [adapter, scope.actorId, scope.tenantId, scenario, JSON.stringify(query)]);
  const update = (patch: Partial<CtiQuery>) => navigate(href(SLUG, null, toParams({ ...query, ...patch }, effective)), { replace: true });
  const active = Object.entries(toParams(query, effective)).filter(([k, v]) => k !== 'view' && v).length;
  return (
    <div className="flex flex-col gap-3">
      <SyntheticBoundary>Indicators use reserved documentation ranges and names only and are shown as inert text. No TAXII, BCBCTI, MITRE ATT&amp;CK or NVD service is contacted. Extraction or observation does not make an indicator malicious.</SyntheticBoundary>
      <ViewNav label="Threat intelligence views" active={effective} items={[
        { id: 'indicators', label: 'Local CTI', to: href(SLUG, null, toParams(query, 'indicators')), hidden: !canLocal },
        { id: 'sharing', label: 'Exchange status (remote)', to: href(SLUG, null, toParams(query, 'sharing')), hidden: !canShare },
      ]} />
      {effective === 'sharing' ? <SharingPanel /> : (
        <>
          <FilterBar label="CTI filters" activeCount={active} onReset={() => navigate(href(SLUG), { replace: true })} summary={result.state === 'ready' || result.state === 'partial' ? `${result.data.length} objects match` : undefined}>
            <SearchInput label="Search CTI by ID, version or normalized value" placeholder="ID@version, value, STIX ID" value={query.text} onChange={(v) => update({ text: v })} className="w-full sm:w-64" />
            <div className="w-full sm:w-48"><FormField label="Collection"><Select value={query.collection} onChange={(e) => update({ collection: e.target.value })} options={[{ value: '', label: 'All collections' }, { value: 'COL-SYN-PRIVATE-ALPHA', label: 'COL-SYN-PRIVATE-ALPHA' }]} /></FormField></div>
            <div className="w-full sm:w-36"><FormField label="Type"><Select value={query.type} onChange={(e) => update({ type: e.target.value })} options={[{ value: '', label: 'Any type' }, ...TYPES.map((t) => ({ value: t, label: t }))]} /></FormField></div>
            <div className="w-full sm:w-36"><FormField label="State (SM-10)"><Select value={query.state} onChange={(e) => update({ state: e.target.value })} options={[{ value: '', label: 'Any' }, ...CTI_STATE.values.map((s) => ({ value: s, label: CTI_STATE.meta[s].label })), { value: 'UNRECOGNISED', label: 'Unrecognised value' }]} /></FormField></div>
            <div className="w-full sm:w-40"><FormField label="Quality factor state"><Select value={query.quality} onChange={(e) => update({ quality: e.target.value })} options={[{ value: '', label: 'Any' }, ...FACTOR_STATE.values.map((s) => ({ value: s, label: `Any factor ${FACTOR_STATE.meta[s].label.toLowerCase()}` }))]} /></FormField></div>
            <div className="w-full sm:w-36"><FormField label="Freshness"><Select value={query.freshness} onChange={(e) => update({ freshness: e.target.value })} options={[{ value: '', label: 'Any' }, { value: 'FRESH', label: 'Within validity' }, { value: 'EXPIRED', label: 'Expired' }, { value: 'UNKNOWN', label: 'Unknown' }]} /></FormField></div>
            <div className="w-full sm:w-40"><FormField label="Correlated incident"><Select value={query.incident} onChange={(e) => update({ incident: e.target.value })} options={[{ value: '', label: 'Any' }, { value: 'INC-SYN-0007', label: 'INC-SYN-0007' }]} /></FormField></div>
            <div className="w-full sm:w-40"><FormField label="Sharing state"><Select value={query.sharing} onChange={(e) => update({ sharing: e.target.value })} options={[{ value: '', label: 'Any' }, { value: 'NONE', label: 'No sharing entry' }, ...SHARE_STATE.values.map((s) => ({ value: s, label: SHARE_STATE.meta[s].label }))]} /></FormField></div>
          </FilterBar>
          <ViewStates result={result} reload={reload} deniedCapabilities={[...A03_CAPS.cti]} emptyTitle="No permitted indicators" loadingLines={8} loadingLabel="Loading local CTI">
            {(list) => list.length === 0 ? <p className="rounded-lg border border-line p-4 text-center text-sm text-ink-2" data-state="no-match">No CTI objects match the current filters.</p> : (
              <DataTable caption="Synthetic CTI objects (latest visible version)" dense rows={list} rowKey={(c) => `${c.id}@${c.version}`} columns={[
                { key: 'id', header: 'Object', rowHeader: true, sortValue: (c) => c.id, render: (c) => <a href={href(SLUG, c.id, { ...toParams(query, 'indicators'), v: String(c.version) })} className="mono text-accent hover:underline" data-cti-link={c.id}>{c.id}@{c.version}</a> },
                { key: 'k', header: 'Kind / type', render: (c) => <span className="flex flex-col gap-0.5"><TokenBadge vocab={CTI_ASSERTION_KIND} value={c.kind} context="Assertion kind" /><span className="mono text-[11px] text-ink-3">{c.observableType}</span></span> },
                { key: 'v', header: 'Normalized value (inert)', render: (c) => (c.normalizedValue ? <InertIndicator value={c.normalizedValue} /> : <span className="text-xs text-ink-3">— not normalized</span>) },
                { key: 's', header: 'State', render: (c) => <TokenBadge vocab={CTI_STATE} value={c.state} context="CTI state" /> },
                { key: 'd', header: 'Disposition (claimed)', render: (c) => <TokenBadge vocab={INDICATOR_DISPOSITION} value={c.disposition} context="Disposition" /> },
                { key: 'f', header: 'Freshness', render: (c) => <span className="text-xs text-ink-2">{freshness(c).label}</span> },
                { key: 'o', header: 'Origin', render: (c) => <span className="text-xs text-ink-2">{c.origin.sourceLabel}</span> },
              ]} />
            )}
          </ViewStates>
        </>
      )}
    </div>
  );
}

function CtiDetail({ id, route }: { id: string; route: Route }) {
  const { adapter, scope, scenario } = useApp();
  const v = route.params.get('v');
  const key = v && /^\d{1,4}$/.test(v) ? `${id}@${v}` : id;
  const [result, reload] = useView(() => adapter.getCti(scope, key), [adapter, scope.actorId, scope.tenantId, scenario, key]);
  const listParams = Object.fromEntries([...route.params.entries()].filter(([k]) => LIST_KEYS.includes(k)));
  return (
    <div className="flex flex-col gap-3">
      <a href={href(SLUG, null, listParams)} className="inline-flex items-center gap-1 self-start text-xs text-accent hover:underline"><ArrowLeft aria-hidden="true" size={13} /> Back to threat intelligence (filters preserved)</a>
      <ViewStates result={result} reload={reload} deniedCapabilities={[...A03_CAPS.cti]} loadingLines={10} loadingLabel="Loading local CTI version">
        {({ item: c, versions }) => {
          const latest = Math.max(...versions);
          return (
            <div className="flex flex-col gap-3" data-cti={`${c.id}@${c.version}`}>
              <Card title={<span className="flex flex-wrap items-center gap-2"><ShieldHalf aria-hidden="true" size={15} />{c.id}@{c.version} <SyntheticBadge /></span>} subtitle={`${c.stixType} · ${c.stixId} (synthetic STIX-shaped ID) · modified ${c.modified}`} actions={<TokenBadge vocab={CTI_STATE} value={c.state} context="CTI state" />}>
                {c.version !== latest && <Alert tone="warning" title="Historical version">This is version {c.version}. Version {latest} is the latest visible version. <a className="text-accent hover:underline" href={href(SLUG, c.id, { v: String(latest) })}>Open v{latest}</a></Alert>}
                <nav aria-label="CTI versions" className="mt-2 flex flex-wrap gap-1 text-xs">{versions.map((n) => <a key={n} href={href(SLUG, c.id, { v: String(n) })} aria-current={n === c.version ? 'page' : undefined} className={n === c.version ? 'rounded border border-accent px-2 font-semibold text-ink-1' : 'rounded border border-line px-2 text-accent hover:underline'}>v{n}</a>)}</nav>
                <dl className="mt-2 grid grid-cols-1 gap-x-6 gap-y-2 text-xs sm:grid-cols-2 lg:grid-cols-3">
                  <KeyValue label="Assertion kind"><TokenBadge vocab={CTI_ASSERTION_KIND} value={c.kind} context="Assertion kind" /></KeyValue>
                  <KeyValue label="Observable type"><span className="mono">{c.observableType}</span></KeyValue>
                  <KeyValue label="Collection"><span className="mono">{c.collection}</span> · {c.classification}</KeyValue>
                  <KeyValue label="Supplied value (inert)"><InertIndicator value={c.value} label="supplied value" /></KeyValue>
                  <KeyValue label="Normalized identity">{c.normalizedValue ? <InertIndicator value={c.normalizedValue} label="normalized value" /> : <span className="text-ink-3">Not normalized (invalid input)</span>}</KeyValue>
                  <KeyValue label="Normalization steps"><ul className="list-disc pl-4">{c.normalization.map((n) => <li key={n}>{n}</li>)}</ul></KeyValue>
                  <KeyValue label="Origin">{c.origin.sourceLabel} <span className="mono text-ink-3">({c.origin.sourceId}{c.origin.internal ? ', internal' : ', external'})</span></KeyValue>
                  <KeyValue label="Producer confidence (kept separate)">{c.origin.producerConfidence ?? '—'}</KeyValue>
                  <KeyValue label="Validity">{c.validFrom ?? '?'} → {c.validUntil ?? '?'} · {freshness(c).label}</KeyValue>
                </dl>
              </Card>
              <Card title="Disposition claims (attributed, not adjudicated)" level={3}>
                <p className="mb-1 flex flex-wrap items-center gap-2 text-xs text-ink-2">Summary: <TokenBadge vocab={INDICATOR_DISPOSITION} value={c.disposition} context="Disposition" /></p>
                {c.dispositionClaims.length === 0 ? <p className="text-xs text-ink-3">No source claims a disposition. The indicator is not treated as malicious.</p> : (
                  <ul className="flex flex-col gap-1 text-xs">{c.dispositionClaims.map((d, i) => <li key={i} className="flex flex-wrap items-center gap-2"><TokenBadge vocab={INDICATOR_DISPOSITION} value={d.claim} /><span className="text-ink-2">{d.source}</span><span className="text-ink-3">{d.at}</span></li>)}</ul>
                )}
              </Card>
              <Card title="Quality vector and uncertainty" subtitle="CTI_RESEARCH factors, each with missing or conflict flags. No combined score." level={3}>
                <FactorList items={c.quality} labels={CTI_QUALITY_LABEL} />
                <p className="mt-2 text-xs text-ink-2"><span className="font-semibold text-ink-1">Uncertainty: </span>{c.uncertainty}</p>
              </Card>
              <Card title="Relationships and references" level={3}>
                {c.relationships.length === 0 ? <p className="text-xs text-ink-3">No asserted relationships.</p> : (
                  <ul className="flex flex-col gap-1 text-xs">{c.relationships.map((r, i) => (
                    <li key={i} className="flex flex-wrap items-center gap-2" data-relationship={r.type}>
                      <span className={r.type === 'ASSERTED' ? 'font-semibold text-ink-1' : 'text-ink-3'}>{r.type === 'ASSERTED' ? 'Asserted relationship' : 'Co-occurrence only (no relationship)'}</span>
                      <span className="mono text-ink-2">→ {r.target}</span>
                      {r.assertedBy && <span className="text-ink-3">by {r.assertedBy}</span>}
                      <span className="text-ink-2">{r.note}</span>
                    </li>
                  ))}</ul>
                )}
                {c.references.length > 0 && <ul className="mt-2 flex flex-col gap-1 text-xs" data-testid="cti-references">{c.references.map((r) => <li key={r.id} className="text-ink-2"><span className="mono text-ink-1">{r.scheme} {r.id}</span> — textual reference only (no link, no live lookup). {r.note}</li>)}</ul>}
              </Card>
              <Card title="Correlation (navigation only)" level={3}>
                <ul className="flex flex-wrap gap-3 text-xs">
                  {c.incidents.map((i) => <li key={i}><a className="mono text-accent hover:underline" href={href('incident-management', i)}>{i}</a></li>)}
                  {c.alerts.map((a) => <li key={a}><a className="mono text-accent hover:underline" href={href('soc', a)}>{a}</a></li>)}
                  {c.evidence.map((e) => <li key={`${e.id}@${e.version}`}><a className="mono text-accent hover:underline" href={href('evidence-vault', e.id, { v: String(e.version) })}>{e.id}@{e.version}</a></li>)}
                  {c.nlpJobId && <li><a className="mono text-accent hover:underline" href={href('artificial-intelligence', c.nlpJobId)}>{c.nlpJobId} (NLP extraction)</a></li>}
                  {!c.incidents.length && !c.alerts.length && !c.evidence.length && !c.nlpJobId && <li className="text-ink-3">No correlated records in scope.</li>}
                </ul>
              </Card>
              <Card title="Version history (preserved)" level={3}>
                <ol className="flex flex-col gap-1 text-xs">{c.versions.map((h) => <li key={h.version} className="flex flex-wrap items-center gap-2"><span className="mono">v{h.version}</span><TokenBadge vocab={CTI_STATE} value={h.state} /><span className="text-ink-3">{h.modified}</span><span className="text-ink-2">{h.change}</span></li>)}</ol>
              </Card>
              {hasA03Projection(scope.actorId, A03_CAPS.ctiSharing) && <Card title="Exchange status for this exact version (loaded separately)" level={3}><SharingPanel filterKey={`${c.id}@${c.version}`} /></Card>}
              {parseToken(CTI_STATE, c.state).value === null && <Alert tone="warning" title="Unrecognised CTI state">The supplied state is not an SM-10 value. Nothing is inferred.</Alert>}
            </div>
          );
        }}
      </ViewStates>
    </div>
  );
}

export function ThreatIntelSection({ route }: { route: Route }) {
  return route.detail ? <CtiDetail id={route.detail} route={route} /> : <CtiList route={route} />;
}
