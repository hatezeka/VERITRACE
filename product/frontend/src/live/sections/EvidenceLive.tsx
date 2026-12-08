import { useMemo, useRef, useState, type ChangeEvent, type ReactNode } from 'react';
import { ArrowLeft, Download, FileUp, GitBranch, PackagePlus, Send } from 'lucide-react';
import { href } from '../../app/router';
import { inventoryFor } from '../domain/inventory';
import { CLASS_LABEL, intentHeadline, registryStatusHeadline, type AssuranceClass } from '../domain/assurance';
import { EVIDENCE_STATE } from '../domain/vocabulary';
import { distinct, filterEvidence, paginate } from '../domain/lists';
import {
  ActionResult, Badge, Button, Dl, HeadlinePill, LiveView, Mono, NoAccess, SectionHeader, UpstreamNotice, errorText, fmtBytes, fmtTime,
  saveVerified, useLive, useStore,
} from '../ui/core';
import { ApiError } from '../api/client';
import type { EvidenceDetail, EvidenceListItem, IntakeReceipt } from '../api/schemas';
import { Card } from '../../components/ui/Card';
import { DataTable } from '../../components/ui/DataTable';
import { FilterBar } from '../../components/ui/FilterBar';
import { Input, SearchInput, Select } from '../../components/ui/Input';
import { FormField } from '../../components/ui/FormField';
import { Pagination } from '../../components/ui/Pagination';
import { Dialog } from '../../components/ui/Dialog';
import { KeyValue } from '../../components/forensic/Forensic';
import { ExaminationsForEvidence, FORENSICS_VIEW, ForensicsLive, ForensicsSubnav } from './ForensicsLive';

const INV = inventoryFor('DASH-02');
type Result = { tone: 'success' | 'error' | 'warning' | 'info'; title: string; body: ReactNode } | null;

export function EvidenceLive({ detail, params }: { detail: string | null; params: URLSearchParams }) {
  // AD-F03-01: Digital Forensics is a nested Evidence Vault view (?view=examinations), not a 17th section.
  if (params.get('view') === FORENSICS_VIEW) return <ForensicsLive detail={detail} params={params} />;
  return detail ? <EvidenceDetailView id={detail} /> : <EvidenceList />;
}

function EvidenceList() {
  const store = useStore();
  const canRead = store.can('evidence.read');
  const load = useLive(canRead ? 'evidence:list' : null, (signal) => store.endpoints.listEvidence({ signal }));
  const [q, setQ] = useState('');
  const [state, setState] = useState('');
  const [cls, setCls] = useState<AssuranceClass | ''>('');
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(25);

  return (
    <div className="flex flex-col gap-4">
      <SectionHeader inv={INV}>{store.can('forensic.read') && <ForensicsSubnav active="evidence" />}</SectionHeader>
      {store.can('evidence.submit') && <SubmitPanel onSubmitted={() => load.reload()} />}
      {!canRead ? <NoAccess operation="evidence.read" /> : (
        <LiveView load={load} what="evidence">
          {(items) => {
            const filtered = filterEvidence(items, { q, state, cls });
            const pg = paginate(filtered, page, size);
            const kinds = new Set(items.map((e) => e.upstream_kind).filter((k): k is string => !!k));
            return (
              <Card title="Evidence inventory" subtitle={`${items.length} most recent item(s) returned by the server (maximum 100). Filtering applies to that window.`}>
                <div className="flex flex-col gap-3">
                  <UpstreamNotice kinds={kinds} />
                  <FilterBar label="Evidence filters" activeCount={[q, state, cls].filter(Boolean).length} onReset={() => { setQ(''); setState(''); setCls(''); setPage(1); }} summary={`${filtered.length} of ${items.length} shown`}>
                    <SearchInput label="Search by identifier, source, digest or media type" placeholder="Search id, source, SHA-256…" value={q} onChange={(v) => { setQ(v); setPage(1); }} />
                    <Select className="sm:w-60" aria-label="Evidence state" value={state} onChange={(e) => { setState(e.target.value); setPage(1); }}
                      options={[{ value: '', label: 'All states' }, ...distinct(items, (e) => e.state).map((s) => ({ value: s, label: EVIDENCE_STATE[s]?.label ?? s }))]} />
                    <Select className="sm:w-60" aria-label="Commitment class" value={cls} onChange={(e) => { setCls(e.target.value as AssuranceClass | ''); setPage(1); }}
                      options={[{ value: '', label: 'All commitment classes' }, ...(Object.keys(CLASS_LABEL) as AssuranceClass[]).map((c) => ({ value: c, label: CLASS_LABEL[c] }))]} />
                  </FilterBar>
                  <DataTable<EvidenceListItem>
                    caption="Evidence items"
                    rows={pg.rows}
                    rowKey={(e) => e.evidence_id}
                    initialSort={{ key: 'received', dir: 'desc' }}
                    empty="No evidence matches the current filters."
                    columns={[
                      { key: 'id', header: 'Evidence', rowHeader: true, render: (e) => <a className="font-mono text-[12px] text-accent hover:underline" href={href('evidence-vault', e.evidence_id)}>{e.evidence_id.slice(0, 8)}…<span className="sr-only"> open evidence {e.evidence_id}</span></a> },
                      { key: 'received', header: 'Received', render: (e) => <span className="whitespace-nowrap text-[12px]">{fmtTime(e.received_at)}</span>, sortValue: (e) => e.received_at },
                      { key: 'source', header: 'Source', render: (e) => <span className="break-all">{e.source_id}</span>, sortValue: (e) => e.source_id },
                      { key: 'media', header: 'Media type', render: (e) => <span className="text-[12px]">{e.media_type}</span> },
                      { key: 'size', header: 'Size', render: (e) => fmtBytes(e.size_bytes), sortValue: (e) => e.size_bytes, className: 'text-right' },
                      { key: 'sha', header: 'SHA-256 (exact bytes)', render: (e) => <Mono value={e.raw_sha256} short label="SHA-256" /> },
                      { key: 'state', header: 'Vault state', render: (e) => <Badge vocab={EVIDENCE_STATE} value={e.state} context="Vault state" /> },
                      { key: 'reg', header: 'Registry commitment', render: (e) => <HeadlinePill h={registryStatusHeadline(e.registry_status)} context="Registry commitment" /> },
                    ]}
                  />
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <Select className="sm:w-60" aria-label="Rows per page" value={String(pg.pageSize)} onChange={(e) => { setSize(Number(e.target.value)); setPage(1); }} options={[10, 25, 50].map((n) => ({ value: String(n), label: `${n} per page` }))} />
                    <Pagination page={pg.page} pageSize={pg.pageSize} total={pg.total} onPageChange={setPage} label="Evidence pages" />
                  </div>
                </div>
              </Card>
            );
          }}
        </LiveView>
      )}
    </div>
  );
}

function newKey(): string {
  return typeof crypto.randomUUID === 'function' ? crypto.randomUUID() : [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/** Exact-byte evidence submission with progress. The idempotency key is fixed per selected file, so a repeat
 * after an unknown outcome is answered as a replay instead of creating a second item. */
function SubmitPanel({ onSubmitted }: { onSubmitted: () => void }) {
  const store = useStore();
  const [file, setFile] = useState<File | null>(null);
  const [source, setSource] = useState('');
  const [media, setMedia] = useState('');
  const [acquired, setAcquired] = useState('');
  const [key, setKey] = useState(newKey);
  const [progress, setProgress] = useState<{ sent: number; total: number } | null>(null);
  const [result, setResult] = useState<Result>(null);
  const [busy, setBusy] = useState(false);
  const ctrl = useRef<AbortController | null>(null);
  const sourceErr = source && !/^[A-Za-z0-9._:-]{1,128}$/.test(source) ? 'Use 1–128 letters, digits, dot, underscore, colon or hyphen.' : null;

  const pick = (e: ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0] ?? null;
    setFile(f); setMedia(f?.type || 'application/octet-stream'); setKey(newKey()); setResult(null); setProgress(null);
  };

  const submit = async () => {
    if (!file || !source || sourceErr) return;
    let acquiredAt: string | undefined;
    if (acquired) {
      const d = new Date(acquired);
      if (Number.isNaN(d.getTime())) { setResult({ tone: 'error', title: 'Invalid acquisition time', body: 'Enter a valid date and time.' }); return; }
      acquiredAt = d.toISOString();
    }
    setBusy(true); setResult(null); setProgress({ sent: 0, total: file.size });
    ctrl.current = store.controller();
    try {
      const { status, data } = await store.endpoints.submitEvidence(file, { sourceId: source, idempotencyKey: key, mediaType: media || 'application/octet-stream', filename: file.name.slice(0, 200), acquiredAt },
        { signal: ctrl.current.signal, onProgress: (sent, total) => setProgress({ sent, total }) });
      setResult(receiptResult(status, data));
      onSubmitted();
    } catch (e) {
      if (e instanceof ApiError && e.kind === 'CONFLICT') {
        const d = e.detail ?? {};
        setResult({ tone: 'warning', title: 'Replay conflict — quarantined', body: <>The idempotency key was already used for different bytes. The new bytes were quarantined{typeof d.quarantined_intake_id === 'string' ? <> as intake <Mono value={d.quarantined_intake_id} short label="quarantined intake" /></> : null}; the original evidence{typeof d.original_evidence_id === 'string' ? <> <a className="text-accent underline" href={href('evidence-vault', d.original_evidence_id)}>{d.original_evidence_id.slice(0, 8)}…</a></> : null} is unchanged.</> });
      } else if (e instanceof ApiError && e.kind === 'OUTCOME_UNKNOWN') {
        setResult({ tone: 'warning', title: 'Outcome unknown', body: <>The upload failed in transit. Submit again with the same file: the unchanged idempotency key <Mono value={key} label="idempotency key" /> makes the server answer with the existing item instead of creating a duplicate.</> });
      } else if (!(e instanceof ApiError && e.kind === 'ABORTED')) {
        setResult({ tone: 'error', title: 'Submission rejected', body: errorText(e) });
      }
    } finally {
      setBusy(false);
      ctrl.current = null;
    }
  };

  const pct = progress && progress.total > 0 ? Math.round((progress.sent / progress.total) * 100) : 0;
  return (
    <Card title="Submit evidence" subtitle="Exact bytes are streamed, hashed (SHA-256) and stored without modification. Evidence is never opened or rendered by this console.">
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <FormField label="File" required><Input type="file" onChange={pick} disabled={busy} /></FormField>
        <FormField label="Source identifier" required error={sourceErr} hint="Collector or host that acquired the evidence."><Input value={source} onChange={(e) => setSource(e.target.value)} disabled={busy} maxLength={128} /></FormField>
        <FormField label="Media type" hint="Declared media type; stored as metadata only."><Input value={media} onChange={(e) => setMedia(e.target.value)} disabled={busy} maxLength={127} /></FormField>
        <FormField label="Acquired at (optional)" hint="Local time; sent as UTC."><Input type="datetime-local" value={acquired} onChange={(e) => setAcquired(e.target.value)} disabled={busy} /></FormField>
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-3">
        <Button variant="primary" onClick={() => void submit()} disabled={!file || !source || !!sourceErr || busy} icon={<FileUp aria-hidden="true" size={15} />}>{busy ? 'Uploading…' : 'Submit'}</Button>
        {busy && <Button variant="ghost" onClick={() => ctrl.current?.abort()}>Cancel</Button>}
        <span className="text-[12px] text-ink-3">Idempotency key: <Mono value={key} short label="idempotency key" /></span>
      </div>
      {progress && (
        <div className="mt-3 flex items-center gap-2">
          <label htmlFor="upload-progress" className="text-[12px] text-ink-2">Upload progress</label>
          <progress id="upload-progress" max={100} value={pct} className="h-2 flex-1" aria-valuetext={`${pct}% (${fmtBytes(progress.sent)} of ${fmtBytes(progress.total)})`} />
          <span className="w-24 text-right text-[12px] tabular-nums text-ink-2">{pct}%</span>
        </div>
      )}
      <div className="mt-3" data-testid="submit-result"><ActionResult result={result} /></div>
    </Card>
  );
}

function receiptResult(status: number, r: IntakeReceipt): Result {
  return {
    tone: r.replayed ? 'info' : 'success',
    title: r.replayed ? 'Replay — existing evidence returned (HTTP 200)' : 'Evidence received (HTTP 201)',
    body: (
      <Dl>
        <KeyValue label="Evidence"><a className="font-mono text-accent underline" href={href('evidence-vault', r.evidence_id)}>{r.evidence_id}</a></KeyValue>
        <KeyValue label="State"><Badge vocab={EVIDENCE_STATE} value={r.state} /></KeyValue>
        <KeyValue label="SHA-256 (server)"><Mono value={r.raw_sha256} label="SHA-256" /></KeyValue>
        <KeyValue label="Size">{fmtBytes(r.size_bytes)}</KeyValue>
        <KeyValue label="HTTP status">{status}</KeyValue>
        <KeyValue label="Replay">{r.replayed ? 'Yes — no new item was created' : 'No'}</KeyValue>
      </Dl>
    ),
  };
}

function EvidenceDetailView({ id }: { id: string }) {
  const store = useStore();
  const load = useLive(`evidence:${id}`, (signal) => store.endpoints.evidence(id, { signal }));
  return (
    <div className="flex flex-col gap-4">
      <SectionHeader inv={INV}>
        <a href={href('evidence-vault')} className="inline-flex w-fit items-center gap-1 text-[13px] text-accent hover:underline"><ArrowLeft aria-hidden="true" size={14} /> Evidence inventory</a>
      </SectionHeader>
      <LiveView load={load} what="This evidence item" lines={8}>{(ev) => <EvidenceBody ev={ev} reload={load.reload} />}</LiveView>
      <RelatedMec05 evidenceId={id} />
    </div>
  );
}

function EvidenceBody({ ev, reload }: { ev: EvidenceDetail; reload: () => void }) {
  const store = useStore();
  const [result, setResult] = useState<Result>(null);
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const kinds = useMemo(() => new Set(ev.registry_intents.map((i) => i.upstream_kind).filter((k): k is string => !!k)), [ev]);

  const download = async () => {
    setBusy('download'); setResult(null);
    try {
      const { blob, declaredSha256 } = await store.endpoints.evidenceContent(ev.evidence_id);
      const out = await saveVerified(blob, declaredSha256, `${ev.evidence_id}.bin`, ev.raw_sha256);
      setResult(out.ok
        ? { tone: 'success', title: 'Original saved as a file', body: <>Recomputed SHA-256 in this browser matches the recorded digest: <Mono value={out.sha256} label="SHA-256" />. This is checksum agreement only: it shows the saved bytes equal the digest this server recorded, and does not establish authenticity, because both values come from the same server. Authenticity needs the independent verifier with a trust configuration obtained independently of the producer. The access was recorded in the audit trail. The content was not opened.</> }
        : { tone: 'error', title: 'Integrity mismatch — not saved', body: out.reason });
    } catch (e) { setResult({ tone: 'error', title: 'Download refused', body: errorText(e) }); }
    finally { setBusy(null); }
  };

  const commit = async () => {
    setConfirm(false); setBusy('commit'); setResult(null);
    try {
      const { data } = await store.endpoints.requestCommitment(ev.evidence_id);
      setResult({ tone: 'info', title: 'Commitment intent recorded (HTTP 202)', body: <>Intent <a className="font-mono text-accent underline" href={href('registry', data.intent_id)}>{data.intent_id}</a> is <HeadlinePill h={intentHeadline(data)} />. An accepted request is not a commitment; follow the intent for independent verification.</> });
      store.cache.invalidate('evidence:'); store.cache.invalidate('registry:'); reload();
    } catch (e) {
      setResult({ tone: e instanceof ApiError && e.kind === 'OUTCOME_UNKNOWN' ? 'warning' : 'error', title: e instanceof ApiError && e.kind === 'OUTCOME_UNKNOWN' ? 'Outcome unknown — not retried' : 'Commitment request refused', body: errorText(e) });
    } finally { setBusy(null); }
  };

  const pkg = async () => {
    setBusy('package'); setResult(null);
    try {
      const { data } = await store.endpoints.requestPackage(ev.evidence_id);
      setResult({ tone: 'info', title: 'Package prepared (HTTP 201)', body: <>Package <a className="font-mono text-accent underline" href={href('independent-verification', data.package_id)}>{data.package_id}</a> is {data.state}. A different authorized principal must approve it before release (separation of duties).</> });
      store.cache.invalidate('packages:');
    } catch (e) { setResult({ tone: 'error', title: 'Package request refused', body: errorText(e) }); }
    finally { setBusy(null); }
  };

  return (
    <div className="flex flex-col gap-4" data-evidence-id={ev.evidence_id}>
      <UpstreamNotice kinds={kinds} />
      <Card title="Evidence item" subtitle="Exact immutable version as stored.">
        <Dl cols={3}>
          <KeyValue label="Evidence ID"><Mono value={ev.evidence_id} label="evidence ID" /></KeyValue>
          <KeyValue label="Source">{ev.source_id}</KeyValue>
          <KeyValue label="Stream / epoch">{ev.stream_id} / {ev.epoch}</KeyValue>
          <KeyValue label="Media type (declared)">{ev.media_type}</KeyValue>
          <KeyValue label="Original name (declared)">{ev.original_name ?? '—'}</KeyValue>
          <KeyValue label="Size">{fmtBytes(ev.size_bytes)}</KeyValue>
          <KeyValue label="Vault state"><Badge vocab={EVIDENCE_STATE} value={ev.state} /></KeyValue>
          <KeyValue label="Received">{fmtTime(ev.received_at)}</KeyValue>
          <KeyValue label="Acquired (declared)">{fmtTime(ev.acquired_at)}</KeyValue>
          <KeyValue label="Sealed">{fmtTime(ev.sealed_at)}</KeyValue>
          <KeyValue label="Published">{fmtTime(ev.published_at)}</KeyValue>
          <KeyValue label="Registry commitment"><HeadlinePill h={registryStatusHeadline(ev.registry_status)} /></KeyValue>
        </Dl>
      </Card>

      <Card title="Cryptographic integrity" subtitle="Each value is a separate assurance dimension; none implies another.">
        <Dl>
          <KeyValue label="Raw content SHA-256 (exact bytes)"><Mono value={ev.raw_sha256} label="raw SHA-256" /></KeyValue>
          {ev.manifest ? (
            <>
              <KeyValue label="Manifest ID"><Mono value={ev.manifest.manifest_id} label="manifest ID" /></KeyValue>
              <KeyValue label="Manifest schema">{ev.manifest.schema}</KeyValue>
              <KeyValue label="Canonical manifest SHA-256 (H_M)"><Mono value={ev.manifest.sha256} label="manifest SHA-256" /></KeyValue>
              <KeyValue label="Signing key (laboratory policy, PD-04 unresolved)"><span className="font-mono text-[12px]">{ev.manifest.key_id}</span></KeyValue>
              <KeyValue label="Signed at">{fmtTime(ev.manifest.signed_at)}</KeyValue>
              <KeyValue label="Ed25519 signature"><Mono value={ev.manifest.signature_hex} short label="signature" /></KeyValue>
            </>
          ) : <KeyValue label="Manifest">Not sealed yet — no manifest, chain position or batch exists.</KeyValue>}
        </Dl>
        <p className="mt-2 text-[12px] text-ink-3">The console displays these values as recorded. Signature validity and signer trust are evaluated by the independent verifier (Independent Verification), not by this view.</p>
        {ev.manifest && (
          <details className="mt-3 rounded border border-line">
            <summary className="cursor-pointer px-3 py-2 text-[13px] text-ink-2">Canonical manifest (RFC 8785 JSON, shown as text)</summary>
            <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all px-3 pb-3 font-mono text-[11.5px] text-ink-2">{ev.manifest.canonical_json}</pre>
          </details>
        )}
      </Card>

      {(ev.chain || ev.batch) && (
        <Card title="Hash chain and Merkle batch" actions={<a className="inline-flex items-center gap-1 text-[13px] text-accent hover:underline" href={href('evidence-provenance', ev.evidence_id)}><GitBranch aria-hidden="true" size={14} /> Integrity lineage</a>}>
          <Dl>
            {ev.chain && <>
              <KeyValue label="Chain position">{ev.chain.stream_id} · epoch {ev.chain.epoch} · position {ev.chain.position}</KeyValue>
              <KeyValue label="Checkpoint key"><span className="font-mono text-[12px]">{ev.chain.key_id}</span></KeyValue>
              <KeyValue label="Previous head"><Mono value={ev.chain.prev_head} short label="previous head" /></KeyValue>
              <KeyValue label="Head (C_i)"><Mono value={ev.chain.head} short label="chain head" /></KeyValue>
            </>}
            {ev.batch && <>
              <KeyValue label="Merkle batch"><Mono value={ev.batch.batch_id} short label="batch ID" /></KeyValue>
              <KeyValue label="Batch state / size / leaf">{ev.batch.state} · {ev.batch.size} leaf(s) · leaf {ev.batch.leaf_index}</KeyValue>
              <KeyValue label="Merkle root (RFC 9162)"><Mono value={ev.batch.root} short label="Merkle root" /></KeyValue>
            </>}
          </Dl>
        </Card>
      )}

      <Card title="Registry intents" subtitle="Each intent is one commitment attempt for the manifest or its batch. Open an intent for per-dimension assurance.">
        <DataTable
          caption="Registry intents for this evidence"
          rows={ev.registry_intents}
          rowKey={(i) => i.intent_id}
          empty="No Registry commitment was requested for this evidence."
          columns={[
            { key: 'id', header: 'Intent', rowHeader: true, render: (i) => <a className="font-mono text-[12px] text-accent hover:underline" href={href('registry', i.intent_id)}>{i.intent_id.slice(0, 8)}…</a> },
            { key: 'subject', header: 'Subject', render: (i) => i.subject_type },
            { key: 'upstream', header: 'Upstream', render: (i) => i.upstream_kind ?? 'UNDECLARED' },
            { key: 'status', header: 'Commitment', render: (i) => <HeadlinePill h={intentHeadline(i)} /> },
            { key: 'updated', header: 'Updated', render: (i) => <span className="text-[12px]">{fmtTime(i.updated_at)}</span> },
          ]}
        />
      </Card>

      <Card title="Actions" subtitle="Each action is authorized again by the server.">
        <div className="flex flex-wrap gap-2">
          {store.can('evidence.read_original') ? <Button onClick={() => void download()} disabled={!!busy} icon={<Download aria-hidden="true" size={15} />}>{busy === 'download' ? 'Downloading…' : 'Download original (audited)'}</Button> : <NoAccess operation="evidence.read_original" />}
          {store.can('registry.request') ? <Button onClick={() => setConfirm(true)} disabled={!!busy || !ev.manifest} disabledReason={!ev.manifest ? 'Not sealed yet' : undefined} icon={<Send aria-hidden="true" size={15} />}>{busy === 'commit' ? 'Requesting…' : 'Request Registry commitment'}</Button> : null}
          {store.can('package.request') ? <Button onClick={() => void pkg()} disabled={!!busy || !ev.manifest} icon={<PackagePlus aria-hidden="true" size={15} />}>{busy === 'package' ? 'Preparing…' : 'Prepare verification package'}</Button> : null}
        </div>
        <div className="mt-3" data-testid="action-result"><ActionResult result={result} /></div>
      </Card>

      <Dialog open={confirm} onClose={() => setConfirm(false)} title="Request a Registry commitment?"
        description="This records a durable commitment intent. A background worker dispatches it to the configured Registry."
        footer={<><Button variant="ghost" onClick={() => setConfirm(false)}>Cancel</Button><Button variant="primary" onClick={() => void commit()}>Record intent</Button></>}>
        <p className="text-[13px] text-ink-2">If this deployment is connected to the genuine Compellio laboratory, the intent leads to a genuine Registry TAR and blockchain transaction. Genuine external writes require explicit project authorization; none is granted to F03. Against the labelled test double, no genuine write occurs.</p>
        <p className="mt-2 text-[13px] text-ink-2">The request is sent once and is never retried automatically.</p>
      </Dialog>
    </div>
  );
}

/** Links from an evidence item to its MEC05 views; each is shown only when the principal holds the read operation. */
function RelatedMec05({ evidenceId }: { evidenceId: string }) {
  const store = useStore();
  const links = [
    store.can('custody.read') ? { to: href('chain-of-custody', evidenceId), label: 'Chain of custody (unsigned records, PD-04)' } : null,
    store.can('provenance.read') ? { to: href('evidence-provenance', evidenceId), label: 'Engine G provenance graph' } : null,
  ].filter((x): x is { to: string; label: string } => x !== null);
  return (
    <>
      {links.length > 0 && (
        <nav aria-label="Related views" className="flex flex-wrap gap-3 text-[13px]" data-testid="related-mec05">
          {links.map((l) => <a key={l.to} className="text-accent underline" href={l.to}>{l.label}</a>)}
        </nav>
      )}
      <ExaminationsForEvidence evidenceId={evidenceId} />
    </>
  );
}
