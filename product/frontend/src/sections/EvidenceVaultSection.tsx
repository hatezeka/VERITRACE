/**
 * DASH-02 Evidence Vault (M08; CAP-08-01/02/03). Inventory, search, canonical filters, pagination
 * and evidence detail over SYNTHETIC fixtures. No real evidence bytes, keys, Registry (Compellio)
 * or chain (Anvil) results exist; external commitments are always UNAVAILABLE in A02.
 */
import { useState } from 'react';
import { ArrowLeft, FileLock2, GitBranch, Link2, Siren } from 'lucide-react';
import { useApp } from '../app/AppContext';
import { useView } from '../app/useView';
import { href, navigate, type Route } from '../app/router';
import { ViewStates } from '../components/ViewStates';
import { Card } from '../components/ui/Card';
import { DataTable, type Column } from '../components/ui/DataTable';
import { Pagination } from '../components/ui/Pagination';
import { FilterBar } from '../components/ui/FilterBar';
import { SearchInput, Select } from '../components/ui/Input';
import { FormField } from '../components/ui/FormField';
import { SyntheticBadge } from '../components/ui/StatusBadge';
import { Button } from '../components/ui/Button';
import { Tabs } from '../components/ui/Tabs';
import { Alert } from '../components/ui/Alert';
import { SimulatedActionDialog } from './SimulatedActionDialog';
import {
  BasisChip, BoundNote, CheckDimensions, ClaimSeparationNote, DigestField, DispositionBadge, KeyValue, TokenBadge,
} from '../components/forensic/Forensic';
import {
  AVAILABILITY, DISPOSITIONS, DISPOSITION_META, INGESTION_STATE, RETENTION_STATE, RUN_STATE, composeDisposition, type Dimension,
} from '../domain/forensics';
import type { EvidenceQuery, EvidenceVM } from '../domain/forensicViewModels';
import { projectAction } from '../domain/permissions';
import { A02_SECTION_CAPS } from '../data/adapters/synthetic/syntheticForensics';
import { EVIDENCE_TYPES } from '../data/adapters/synthetic/forensicFixtures';

export const VAULT_PAGE_SIZE = 25;
const SLUG = 'evidence-vault';
const TYPE_LABEL = (t: string) => t.replace(/_/g, ' ').toLowerCase();
const LIST_KEYS = ['q', 'type', 'kind', 'source', 'incident', 'class', 'retention', 'integrity', 'version', 'page'] as const;

export function vaultQueryFromParams(p: URLSearchParams): EvidenceQuery {
  const page = Number.parseInt(p.get('page') ?? '1', 10);
  const allowed = (v: string | null, list: readonly string[]) => (v && list.includes(v) ? v : '');
  const idLike = (v: string | null) => (v && /^[A-Z0-9-]{3,40}$/.test(v) ? v : '');
  return {
    text: (p.get('q') ?? '').slice(0, 200),
    evidenceType: allowed(p.get('type'), EVIDENCE_TYPES),
    kind: allowed(p.get('kind'), ['ORIGINAL', 'DERIVED']),
    source: idLike(p.get('source')),
    incident: idLike(p.get('incident')),
    classification: allowed(p.get('class'), ['RESTRICTED', 'CONFIDENTIAL', 'INTERNAL']),
    retention: allowed(p.get('retention'), [...RETENTION_STATE.values, 'UNRECOGNISED']),
    integrity: allowed(p.get('integrity'), DISPOSITIONS),
    version: p.get('version') === 'all' ? 'all' : 'latest',
    page: Number.isFinite(page) && page > 0 && page < 10_000 ? page : 1,
    pageSize: VAULT_PAGE_SIZE,
  };
}

function toParams(q: EvidenceQuery): Record<string, string> {
  return {
    q: q.text, type: q.evidenceType, kind: q.kind, source: q.source, incident: q.incident, class: q.classification,
    retention: q.retention, integrity: q.integrity, version: q.version === 'all' ? 'all' : '', page: q.page > 1 ? String(q.page) : '',
  };
}

const dimDisposition = (e: EvidenceVM, d: Dimension) => composeDisposition(e.checks.filter((c) => c.dimension === d)).disposition;

function EvidenceList({ route }: { route: Route }) {
  const { adapter, scope, scenario } = useApp();
  const query = vaultQueryFromParams(route.params);
  const [result, reload] = useView(() => adapter.listEvidence(scope, query), [adapter, scope.actorId, scope.tenantId, scenario, JSON.stringify(query)]);
  const update = (patch: Partial<EvidenceQuery>) => navigate(href(SLUG, null, toParams({ ...query, page: 1, ...patch })), { replace: true });
  const active = [query.text, query.evidenceType, query.kind, query.source, query.incident, query.classification, query.retention, query.integrity, query.version === 'all' ? 'all' : ''].filter(Boolean).length;
  const listParams = toParams(query);

  const cols: Column<EvidenceVM>[] = [
    {
      key: 'id', header: 'Evidence', rowHeader: true, sortValue: (e) => `${e.id}@${String(e.version).padStart(4, '0')}`,
      render: (e) => (
        <a href={href(SLUG, e.id, { ...listParams, v: String(e.version) })} className="flex min-w-0 flex-col hover:underline" data-evidence-link={`${e.id}@${e.version}`}>
          <span className="max-w-[22rem] truncate text-ink-1">{e.title}</span>
          <span className="mono text-[11px] text-ink-3">{e.id} · v{e.version}</span>
        </a>
      ),
    },
    { key: 'type', header: 'Type', sortValue: (e) => e.evidenceType, render: (e) => <span className="whitespace-nowrap text-ink-2">{TYPE_LABEL(e.evidenceType)}</span> },
    { key: 'kind', header: 'Kind', render: (e) => <span className="text-xs text-ink-2">{e.kind === 'DERIVED' ? 'Derived' : 'Original'}</span> },
    { key: 'ing', header: 'Ingestion', render: (e) => <TokenBadge vocab={INGESTION_STATE} value={e.ingestionState} context="Ingestion state" /> },
    { key: 'int', header: 'Integrity', render: (e) => <DispositionBadge disposition={dimDisposition(e, 'INTEGRITY')} context="Integrity" /> },
    { key: 'auth', header: 'Authenticity', render: (e) => <DispositionBadge disposition={dimDisposition(e, 'AUTHENTICITY')} context="Authenticity" /> },
    { key: 'ext', header: 'External commitment', render: (e) => <DispositionBadge disposition={dimDisposition(e, 'EXTERNAL_COMMITMENT')} context="External commitment" /> },
    { key: 'ret', header: 'Retention', render: (e) => <TokenBadge vocab={RETENTION_STATE} value={e.retention.state} context="Retention" /> },
    { key: 'cls', header: 'Classification', render: (e) => <span className="text-[11px] uppercase tracking-wide text-ink-3">{e.classification}</span> },
  ];

  return (
    <div className="flex flex-col gap-3">
      <p className="text-xs text-ink-3">
        Evidence inventory for tenant <span className="mono text-ink-2">{scope.tenantId}</span>. Each row is an exact evidence version. Originals and separately
        derived artifacts are distinct records. All outcomes are synthetic fixture values.
      </p>
      <FilterBar
        label="Evidence filters"
        activeCount={active}
        onReset={() => navigate(href(SLUG), { replace: true })}
        summary={result.state === 'ready' || result.state === 'partial' ? `${result.data.total} of ${result.data.scopeTotal} synthetic evidence versions in scope match` : undefined}
      >
        <SearchInput label="Search evidence by ID, title, digest, source, asset or incident" placeholder="Search ID, title, digest, source, asset, incident" value={query.text} onChange={(v) => update({ text: v })} className="w-full sm:w-80" />
        <div className="w-full sm:w-44">
          <FormField label="Evidence type">
            <Select value={query.evidenceType} onChange={(e) => update({ evidenceType: e.target.value })} options={[{ value: '', label: 'All types' }, ...EVIDENCE_TYPES.map((t) => ({ value: t, label: TYPE_LABEL(t) }))]} />
          </FormField>
        </div>
        <div className="w-full sm:w-36">
          <FormField label="Kind">
            <Select value={query.kind} onChange={(e) => update({ kind: e.target.value })} options={[{ value: '', label: 'Original and derived' }, { value: 'ORIGINAL', label: 'Original' }, { value: 'DERIVED', label: 'Derived' }]} />
          </FormField>
        </div>
        <div className="w-full sm:w-44">
          <FormField label="Integrity disposition">
            <Select value={query.integrity} onChange={(e) => update({ integrity: e.target.value })} options={[{ value: '', label: 'Any' }, ...DISPOSITIONS.map((d) => ({ value: d, label: DISPOSITION_META[d].label }))]} />
          </FormField>
        </div>
        <div className="w-full sm:w-40">
          <FormField label="Retention">
            <Select value={query.retention} onChange={(e) => update({ retention: e.target.value })} options={[{ value: '', label: 'Any' }, ...RETENTION_STATE.values.map((r) => ({ value: r, label: RETENTION_STATE.meta[r].label })), { value: 'UNRECOGNISED', label: 'Unrecognised value' }]} />
          </FormField>
        </div>
        <div className="w-full sm:w-36">
          <FormField label="Classification">
            <Select value={query.classification} onChange={(e) => update({ classification: e.target.value })} options={[{ value: '', label: 'Any' }, ...['RESTRICTED', 'CONFIDENTIAL', 'INTERNAL'].map((c) => ({ value: c, label: c.toLowerCase() }))]} />
          </FormField>
        </div>
        <div className="w-full sm:w-40">
          <FormField label="Versions">
            <Select value={query.version} onChange={(e) => update({ version: e.target.value as EvidenceQuery['version'] })} options={[{ value: 'latest', label: 'Latest per evidence ID' }, { value: 'all', label: 'All versions' }]} />
          </FormField>
        </div>
        {(query.source || query.incident) && (
          <p className="w-full text-xs text-ink-2" data-testid="linked-filter">
            Linked filter: {query.source && <>source <span className="mono">{query.source}</span> </>}
            {query.incident && <>incident <span className="mono">{query.incident}</span></>}
            <button type="button" className="ml-2 text-accent hover:underline" onClick={() => update({ source: '', incident: '' })}>Remove linked filter</button>
          </p>
        )}
      </FilterBar>
      <ViewStates result={result} reload={reload} deniedCapabilities={A02_SECTION_CAPS.vault} emptyTitle="No permitted evidence in this scope" loadingLines={10}>
        {(page) =>
          page.items.length === 0 ? (
            <div className="rounded-lg border border-line p-6 text-center text-sm text-ink-2" data-state="no-match">
              No evidence matches the current filters. {page.scopeTotal} evidence versions are in scope.
              <div className="mt-2"><Button size="sm" onClick={() => navigate(href(SLUG), { replace: true })}>Clear filters</Button></div>
            </div>
          ) : (
            <div className="flex flex-col gap-2">
              <DataTable caption={`Synthetic evidence versions, page ${query.page}`} columns={cols} rows={page.items} rowKey={(e) => `${e.id}@${e.version}`} dense />
              <Pagination page={query.page} pageSize={VAULT_PAGE_SIZE} total={page.total} onPageChange={(p) => navigate(href(SLUG, null, toParams({ ...query, page: p })), { replace: true })} label="Evidence pages" />
              <BoundNote>Bounded: at most {VAULT_PAGE_SIZE} rows per page (adapter maximum 100); search text is truncated at 200 characters.</BoundNote>
            </div>
          )
        }
      </ViewStates>
    </div>
  );
}

/** SHA-256 recomputed in this browser over the synthetic preview bytes. Shown separately from the fixture outcome. */
function BrowserRecompute({ content, recorded }: { content: string; recorded: string | null }) {
  const [state, setState] = useState<{ status: 'idle' | 'running' | 'done' | 'unavailable'; hex?: string }>({ status: 'idle' });
  async function run() {
    const subtle = globalThis.crypto?.subtle;
    if (!subtle) return setState({ status: 'unavailable' });
    setState({ status: 'running' });
    const buf = await subtle.digest('SHA-256', new TextEncoder().encode(content));
    setState({ status: 'done', hex: [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('') });
  }
  return (
    <div className="mt-1 flex flex-col gap-1 rounded border border-dashed border-line px-2 py-1.5 text-[11px]" data-testid="browser-recompute" data-recompute={state.status === 'done' ? (state.hex === recorded ? 'MATCH' : 'MISMATCH') : state.status.toUpperCase()}>
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" variant="ghost" className="h-auto! min-h-8 whitespace-normal! py-1 text-left" onClick={() => void run()} disabled={state.status === 'running'}>Recompute SHA-256 of preview bytes in this browser</Button>
        <BasisChip basis="BROWSER_RECOMPUTED" />
      </div>
      {state.status === 'unavailable' && <span className="text-st-unavailable">Web Crypto is unavailable in this browser context; no recomputation was performed.</span>}
      {state.status === 'done' && (
        <span className="text-ink-2" role="status">
          Recomputed: <span className="mono break-all">{state.hex}</span> —{' '}
          {state.hex === recorded ? <strong className="text-ink-1">matches the recorded digest</strong> : <strong className="text-st-invalid">does not match the recorded digest</strong>}. This compares synthetic preview text only; it is not independent verification.
        </span>
      )}
    </div>
  );
}

function EvidenceDetail({ id, route }: { id: string; route: Route }) {
  const { adapter, scope, scenario } = useApp();
  const v = route.params.get('v');
  const key = v && /^\d{1,4}$/.test(v) ? `${id}@${v}` : id;
  const [result, reload] = useView(() => adapter.getEvidence(scope, key), [adapter, scope.actorId, scope.tenantId, scenario, key]);
  const [tab, setTab] = useState(route.params.get('tab') ?? 'integrity');
  const [dialog, setDialog] = useState<null | 'hold' | 'access'>(null);
  const listParams = Object.fromEntries([...route.params.entries()].filter(([k]) => (LIST_KEYS as readonly string[]).includes(k)));
  const hold = projectAction(scope.actorId, 'CAP-08-03', 'request');
  const access = projectAction(scope.actorId, 'CAP-08-01', 'request');

  return (
    <div className="flex flex-col gap-3">
      <a href={href(SLUG, null, listParams)} className="inline-flex items-center gap-1 self-start text-xs text-accent hover:underline">
        <ArrowLeft aria-hidden="true" size={13} /> Back to vault (filters preserved)
      </a>
      <ViewStates result={result} reload={reload} deniedCapabilities={A02_SECTION_CAPS.vault} loadingLines={10}>
        {({ item: e, versions }) => {
          const original = e.digests.find((d) => d.kind === 'ORIGINAL_BYTES');
          return (
            <div className="flex flex-col gap-4" data-evidence={`${e.id}@${e.version}`}>
              <Card
                title={<span className="flex flex-wrap items-center gap-2"><FileLock2 aria-hidden="true" size={15} />{e.title} <SyntheticBadge /></span>}
                subtitle={`${e.id} · version ${e.version} of ${versions.join(', ')} · ${e.kind === 'DERIVED' ? 'derived artifact' : 'original capture'} · tenant ${e.tenantId}`}
                actions={
                  <>
                    <Button size="sm" disabledReason={hold.allowed ? undefined : hold.reason} onClick={() => setDialog('hold')}>Request legal hold</Button>
                    <Button size="sm" disabledReason={access.allowed ? undefined : access.reason} onClick={() => setDialog('access')}>Request access</Button>
                  </>
                }
              >
                {versions.length > 1 && (
                  <nav aria-label="Evidence versions" className="mb-3 flex flex-wrap items-center gap-1.5 text-xs">
                    <span className="text-ink-3">Versions:</span>
                    {versions.map((n) => (
                      <a key={n} href={href(SLUG, e.id, { ...listParams, v: String(n) })} aria-current={n === e.version ? 'page' : undefined} className={n === e.version ? 'rounded bg-accent/15 px-1.5 font-semibold text-ink-1' : 'rounded px-1.5 text-accent hover:underline'}>
                        v{n}
                      </a>
                    ))}
                    <span className="text-ink-3">— each version keeps its own digests, checks and custody.</span>
                  </nav>
                )}
                {e.identityConflict && <Alert tone="warning" title="Identity conflict recorded">{e.identityConflict}</Alert>}
                {e.humanReview.required && (
                  <Alert tone="info" title="Human review required">{e.humanReview.reason}</Alert>
                )}
                <dl className="mt-3 grid grid-cols-1 gap-x-6 gap-y-2 text-xs sm:grid-cols-2 lg:grid-cols-4">
                  <KeyValue label="Evidence type">{TYPE_LABEL(e.evidenceType)}</KeyValue>
                  <KeyValue label="Classification">{e.classification.toLowerCase()}</KeyValue>
                  <KeyValue label="Ingestion (SM-01)"><TokenBadge vocab={INGESTION_STATE} value={e.ingestionState} context="Ingestion state" /></KeyValue>
                  <KeyValue label="Availability"><TokenBadge vocab={AVAILABILITY} value={e.availability} context="Availability" /></KeyValue>
                  <KeyValue label="Retention (SM-15)">
                    <span className="flex flex-col gap-0.5"><TokenBadge vocab={RETENTION_STATE} value={e.retention.state} context="Retention" /><span className="text-ink-3">{e.retention.policy}{e.retention.holdRef ? ` · ${e.retention.holdRef}` : ''}</span></span>
                  </KeyValue>
                  <KeyValue label="Source">{e.source ? <a className="text-accent hover:underline" href={href(SLUG, null, { source: e.source.id })}>{e.source.name} <span className="mono">({e.source.id})</span></a> : 'Not recorded'}</KeyValue>
                  <KeyValue label="Collector"><span className="mono">{e.collector?.id ?? 'Not recorded'}</span></KeyValue>
                  <KeyValue label="Stream position">{e.stream ? <span className="mono">{e.stream.id} · {e.stream.epoch} · seq {e.stream.sequence ?? 'unknown'}</span> : 'Not recorded'}</KeyValue>
                  <KeyValue label="Acquired">{e.acquiredAt ?? 'Unknown'} <span className="text-ink-3">({e.acquiredUncertainty})</span></KeyValue>
                  <KeyValue label="Ingested">{e.ingestedAt ?? 'Unknown'}</KeyValue>
                  <KeyValue label="Size">{e.sizeBytes === null ? 'Unknown' : `${e.sizeBytes.toLocaleString('en-GB')} bytes`}</KeyValue>
                  <KeyValue label="Derived from">
                    {e.derivedFrom ? (
                      <span><a className="mono text-accent hover:underline" href={href(SLUG, e.derivedFrom.id, { v: String(e.derivedFrom.version) })}>{e.derivedFrom.id}@{e.derivedFrom.version}</a> <span className="text-ink-3">({e.derivedFrom.transformation})</span></span>
                    ) : e.kind === 'DERIVED' ? 'Input not recorded' : 'Original (no input)'}
                  </KeyValue>
                </dl>
                <div className="mt-3 flex flex-wrap gap-3 text-xs">
                  <a className="inline-flex items-center gap-1 text-accent hover:underline" href={href('chain-of-custody', e.id, { v: String(e.version) })}><Link2 aria-hidden="true" size={13} />Custody timeline</a>
                  {e.provenanceProjectionId && <a className="inline-flex items-center gap-1 text-accent hover:underline" href={href('evidence-provenance', null, { projection: e.provenanceProjectionId, node: `${e.id}@${e.version}` })}><GitBranch aria-hidden="true" size={13} />Provenance graph</a>}
                  {e.incidentIds.map((i) => <a key={i} className="inline-flex items-center gap-1 text-accent hover:underline" href={href('incident-management', i)}><Siren aria-hidden="true" size={13} />{i}</a>)}
                  {e.assetIds.map((a) => <a key={a} className="mono text-accent hover:underline" href={href('assets', a)}>{a}</a>)}
                </div>
              </Card>
              <Card title="Evidence detail">
                <Tabs
                  label="Evidence detail views"
                  value={tab}
                  onChange={setTab}
                  items={[
                    {
                      id: 'integrity', label: 'Checks by dimension',
                      content: (
                        <div className="flex flex-col gap-3">
                          <ClaimSeparationNote />
                          <CheckDimensions
                            checks={e.checks}
                            browserRecompute={e.preview && original?.recomputable ? { 'raw-hash': <BrowserRecompute content={e.preview.content} recorded={original.value} /> } : undefined}
                          />
                        </div>
                      ),
                    },
                    {
                      id: 'digests', label: `Digests (${e.digests.length})`,
                      content: (
                        <div className="grid grid-cols-1 gap-2 lg:grid-cols-2">
                          {e.digests.map((d) => <DigestField key={d.kind} digest={d} />)}
                        </div>
                      ),
                    },
                    {
                      id: 'refs', label: 'Proof references',
                      content: (
                        <dl className="grid grid-cols-1 gap-x-6 gap-y-3 text-xs sm:grid-cols-2">
                          <KeyValue label="Manifest signature envelope">{e.signatureRef ? <span className="mono">{e.signatureRef.envelope} · key {e.signatureRef.keyRef}</span> : <span className="text-st-missing">Not recorded</span>}</KeyValue>
                          <KeyValue label="Hash-chain position">{e.chainRef ? <span className="mono">{e.chainRef.stream} · {e.chainRef.epoch} · position {e.chainRef.position}</span> : <span className="text-st-missing">Not recorded</span>}</KeyValue>
                          <KeyValue label="Merkle batch membership">{e.merkleRef ? <span className="mono">{e.merkleRef.batchId} · leaf {e.merkleRef.leafIndex} of {e.merkleRef.treeSize}</span> : <span className="text-st-missing">Not recorded</span>}</KeyValue>
                          <KeyValue label="Registry TAR reference">
                            {e.tarRef ? <span><span className="mono">{e.tarRef.id} · logical v{e.tarRef.logicalVersion}</span> <span className="text-synthetic">({e.tarRef.note})</span></span> : <span className="text-st-unavailable">None — no Registry integration in A02</span>}
                          </KeyValue>
                        </dl>
                      ),
                    },
                    {
                      id: 'runs', label: `Verification history (${e.runs.length})`,
                      content: e.runs.length === 0 ? (
                        <p className="text-xs text-ink-3">No verification run is recorded in this projection. Absence of a run is not a verification outcome.</p>
                      ) : (
                        <DataTable
                          caption="Verification runs (SM-02), synthetic"
                          dense
                          rows={e.runs}
                          rowKey={(r) => r.id}
                          columns={[
                            { key: 'id', header: 'Run', rowHeader: true, render: (r) => <span className="mono text-ink-1">{r.id}</span> },
                            { key: 'st', header: 'State', render: (r) => <TokenBadge vocab={RUN_STATE} value={r.state} context="Run state" /> },
                            { key: 'at', header: 'At', render: (r) => <span className="text-ink-2">{r.at}</span> },
                            { key: 'pol', header: 'Policy / scope', render: (r) => <span className="mono text-[11px] text-ink-2">{r.policy} · {r.scope}</span> },
                            { key: 'n', header: 'Note', render: (r) => <span className="text-ink-2">{r.note}</span> },
                          ]}
                        />
                      ),
                    },
                    {
                      id: 'limits', label: 'Limitations & review',
                      content: (
                        <div className="flex flex-col gap-2 text-xs">
                          <p className="text-ink-1">{e.humanReview.required ? 'Human review required: ' : 'No human-review trigger: '}<span className="text-ink-2">{e.humanReview.reason}</span></p>
                          <ul className="list-disc pl-5 text-ink-2">{e.limitations.map((l, i) => <li key={i}>{l}</li>)}</ul>
                        </div>
                      ),
                    },
                    {
                      id: 'preview', label: 'Preview',
                      content: e.preview ? (
                        <div className="flex flex-col gap-1">
                          <p className="text-[11px] text-ink-3">Synthetic preview bytes, displayed as plain text only. Content is untrusted.</p>
                          <pre className="mono max-h-72 overflow-auto whitespace-pre-wrap break-all rounded border border-line bg-surface-2 p-3 text-[11.5px] text-ink-1" data-testid="evidence-preview">{e.preview.content}</pre>
                        </div>
                      ) : (
                        <p className="text-xs text-ink-3">No preview is available for this evidence version.</p>
                      ),
                    },
                  ]}
                />
              </Card>
              <SimulatedActionDialog open={dialog === 'hold'} onClose={() => setDialog(null)} title="Request legal hold (simulated)" capabilityId="CAP-08-03" operation="request" targetId={`${e.id}@${e.version}`} askExpiry={false} />
              <SimulatedActionDialog open={dialog === 'access'} onClose={() => setDialog(null)} title="Request evidence access (simulated)" capabilityId="CAP-08-01" operation="request" targetId={`${e.id}@${e.version}`} askExpiry />
            </div>
          );
        }}
      </ViewStates>
    </div>
  );
}

export function EvidenceVaultSection({ route }: { route: Route }) {
  return route.detail ? <EvidenceDetail id={route.detail} route={route} /> : <EvidenceList route={route} />;
}
