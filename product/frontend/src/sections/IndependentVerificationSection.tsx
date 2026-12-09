/**
 * DASH-10 Independent Verification (M22; CAP-22-01..03; SM-02) over SYNTHETIC prototype packages.
 *
 * Every cryptographic check is an ACTUAL computation in this browser (WebCrypto SHA-256 and Ed25519,
 * RFC 8785 JCS, hash chain, RFC 9162 Merkle) over the exact package bytes. Trust comes only from the
 * independently selected synthetic trust configuration; package-supplied keys, roots, heads and
 * external observations are never trusted. No Registry, RPC or blockchain is read. The production
 * trust configuration is not configured. This is not the P24 verifier, package format or CLI.
 */
import { useEffect, useMemo, useRef, useState, type ChangeEvent } from 'react';
import { ArrowLeft, BadgeCheck, FileUp, RotateCcw } from 'lucide-react';
import { useApp } from '../app/AppContext';
import { useView } from '../app/useView';
import { href, navigate, type Route } from '../app/router';
import { ViewStates } from '../components/ViewStates';
import { Card } from '../components/ui/Card';
import { DataTable } from '../components/ui/DataTable';
import { FormField } from '../components/ui/FormField';
import { Input, Select } from '../components/ui/Input';
import { Button } from '../components/ui/Button';
import { Alert } from '../components/ui/Alert';
import { SyntheticBadge } from '../components/ui/StatusBadge';
import { KeyValue, TokenBadge } from '../components/forensic/Forensic';
import { ViewNav } from '../components/a03/A03';
import { A04BasisChip, A04Boundary, CheckTable, DimensionGrid, DispositionBanner, ExportControls, verificationCsv, verificationReportContent } from '../components/a04/A04';
import { A04_CAPS, DISPOSITION } from '../domain/a04';
import { CHECK_OUTCOME } from '../domain/forensics';
import { base64ToBytes, bytesToBase64, bytesToHex, sha256, utf8 } from '../domain/a04/bytes';
import { DIMENSIONS, dimensionOutcome, LIMITS, verifyPackage, type TrustConfiguration, type VerificationPolicy, type VerificationReport } from '../domain/a04/verifier';
import { ed25519Supported } from '../domain/a04/ed25519';
import { findGrant } from '../domain/permissions';
import type { VerificationCatalogVM } from '../domain/a04ViewModels';

const SLUG = 'independent-verification';
const CAPS = [...A04_CAPS.verification];
const ID = /^[A-Z0-9-]{3,40}$/;

function useCatalog() {
  const { adapter, scope, scenario } = useApp();
  return useView(() => adapter.getVerificationCatalog(scope), [adapter, scope.actorId, scope.tenantId, scenario]);
}

function canVerify(actorId: string) {
  return CAPS.some((c) => findGrant(actorId, c, 'verify'));
}

type Run = { state: 'running' } | { state: 'done'; report: VerificationReport; fileSha256: string } | { state: 'failed'; message: string };

/** Run the verifier over exact text whenever inputs change. */
function useVerification(text: string | null, policy: VerificationPolicy | undefined, cfg: TrustConfiguration | undefined): Run | null {
  const [execution, setExecution] = useState<{
    text: string; policy: VerificationPolicy; config: TrustConfiguration; result: Run;
  } | null>(null);
  useEffect(() => {
    if (text === null || !policy || !cfg) return;
    let live = true;
    const record = (result: Run) => {
      if (live) setExecution({ text, policy, config: cfg, result });
    };
    void (async () => {
      try {
        const [report, fileSha] = await Promise.all([verifyPackage(text, policy, cfg), sha256(utf8(text))]);
        record({ state: 'done', report, fileSha256: bytesToHex(fileSha) });
      } catch (e) {
        record({ state: 'failed', message: e instanceof Error ? e.message.slice(0, 200) : 'Verification could not run' });
      }
    })();
    return () => {
      live = false;
    };
  }, [text, policy, cfg]);
  if (text === null || !policy || !cfg) return null;
  return execution?.text === text && execution.policy === policy && execution.config === cfg
    ? execution.result : { state: 'running' };
}

function PolicyTrustPickers({ catalog, policyId, trustId, onChange }: { catalog: VerificationCatalogVM; policyId: string; trustId: string; onChange: (p: { policy?: string; trust?: string }) => void }) {
  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap gap-3">
        <div className="w-full sm:w-72"><FormField label="Verification policy (independently selected)"><Select value={policyId} onChange={(e) => onChange({ policy: e.target.value })} options={catalog.policies.map((p) => ({ value: p.policyId, label: `${p.policyId} — ${p.label}` }))} /></FormField></div>
        <div className="w-full sm:w-80"><FormField label="Trust configuration (separate from the package)"><Select value={trustId} onChange={(e) => onChange({ trust: e.target.value })} options={catalog.trustConfigurations.map((c) => ({ value: c.configId, label: `${c.configId} — ${c.label}` }))} /></FormField></div>
      </div>
      <p className="text-[11px] text-ink-3" data-testid="production-trust">Production trust configuration <span className="mono">{catalog.productionTrust.configId}</span>: <strong>not configured</strong> — {catalog.productionTrust.note} It cannot be selected.</p>
    </div>
  );
}

function RunResult({ run, name, title }: { run: Run | null; name: string; title: string }) {
  if (!run || run.state === 'running') return <p className="text-xs text-ink-3" role="status" data-testid="verification-running">Verifying in this browser…</p>;
  if (run.state === 'failed') return <Alert tone="error" title="Verification could not run">{run.message}. No result is shown as successful.</Alert>;
  const r = run.report;
  return (
    <div className="flex flex-col gap-3" data-testid="verification-result" data-run-id={r.runId}>
      <DispositionBanner report={r} />
      <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-xs sm:grid-cols-2 lg:grid-cols-4">
        <KeyValue label="Package file SHA-256 (computed now)"><span className="mono break-all" data-testid="file-sha256">{run.fileSha256}</span></KeyValue>
        <KeyValue label="Computed canonical manifest digest H_M"><span className="mono break-all" data-testid="computed-hm">{r.computedManifestDigest ?? 'not computed'}</span></KeyValue>
        <KeyValue label="Run identity (prototype)"><span className="mono break-all">{r.runId}</span></KeyValue>
        <KeyValue label="Verifier · time"><span data-testid="verifier-time" data-ms={r.timings.totalMs.toFixed(2)}>{r.verifier} · {r.timings.totalMs.toFixed(1)} ms</span></KeyValue>
      </dl>
      <Card title="Verification dimensions (independent; no aggregate score)" level={3}><DimensionGrid checks={r.checks} /></Card>
      {r.checks.length > 0 && <CheckTable checks={r.checks} />}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <Card title="Trust assumptions" level={3}><ul className="list-disc pl-5 text-xs text-ink-2" data-testid="trust-assumptions">{r.trustAssumptions.map((a) => <li key={a}>{a}</li>)}</ul></Card>
        <Card title="SM-02 run history" level={3}><ol className="flex flex-col gap-1 text-xs text-ink-2">{r.runHistory.map(([a, b, why], i) => <li key={i}><span className="mono">{a} → {b}</span> · {why}</li>)}</ol></Card>
      </div>
      {Object.keys(r.ignoredProducerAssertions).length > 0 && (
        <p className="text-xs text-ink-3" data-testid="ignored-assertions">Producer assertions recorded and <strong>ignored</strong>: {Object.entries(r.ignoredProducerAssertions).map(([k, v]) => `${k}=${v}`).join('; ')}</p>
      )}
      <ExportControls name={name} content={() => verificationReportContent(r)} csv={() => verificationCsv(r)} printTitle={title} printBody={() => (
        <>
          <h2 className="text-sm font-semibold">{title}</h2>
          <p>Package {r.packageId ?? 'unreadable'} · policy {r.policy.policyId} {r.policy.version} · trust {r.trustConfig} · disposition {r.disposition} · run {r.runId}</p>
          <table className="w-full border-collapse text-left"><caption className="text-left font-semibold">Per-check results</caption><thead><tr><th scope="col">Check</th><th scope="col">Outcome</th><th scope="col">Reason</th><th scope="col">Basis</th></tr></thead>
            <tbody>{r.checks.map((c) => <tr key={c.check}><th scope="row" className="mono font-normal">{c.check}</th><td>{c.outcome}</td><td>{c.reason}</td><td>{c.basis}</td></tr>)}</tbody></table>
          <ul className="list-disc pl-5">{r.trustAssumptions.map((a) => <li key={a}>{a}</li>)}</ul>
          <p>{r.scope}</p>
        </>
      )} />
    </div>
  );
}

function PackageList({ catalog }: { catalog: VerificationCatalogVM }) {
  if (catalog.packages.length === 0) return <p className="rounded-lg border border-line p-4 text-center text-sm text-ink-2" data-state="no-packages">No synthetic package is disclosed to this tenant scope. A local package file can still be imported.</p>;
  return (
    <DataTable caption="Synthetic verification packages (prototype format, not P24)" dense rows={catalog.packages} rowKey={(p) => p.id} columns={[
      { key: 'id', header: 'Package', rowHeader: true, render: (p) => <a className="mono text-accent hover:underline" href={href(SLUG, p.id)} data-package-link={p.id}>{p.id}</a> },
      { key: 't', header: 'Fixture scenario', render: (p) => <span className="text-ink-2">{p.title}</span> },
      { key: 'e', header: 'Evidence', render: (p) => <span className="mono text-[11px]">{p.evidenceRef}</span> },
      { key: 's', header: 'Size', render: (p) => <span className="tabular-nums">{p.sizeBytes.toLocaleString('en')} B</span> },
      { key: 'h', header: 'File SHA-256 (fixture identity)', render: (p) => <span className="mono text-[11px] text-ink-3">{p.fileSha256.slice(0, 16)}…</span> },
      { key: 'd', header: 'Default policy · trust', render: (p) => <span className="mono text-[11px]">{p.defaultPolicy} · {p.defaultTrustConfig}</span> },
    ]} />
  );
}

function References({ text }: { text: string }) {
  const refs = useMemo(() => {
    try {
      const p = JSON.parse(text) as { references?: { incidentIds?: unknown; custodyKeys?: unknown; provenanceProjection?: unknown; batch?: unknown }; evidence?: { ref?: unknown; version?: unknown } };
      const ids = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && /^[A-Za-z0-9:@._-]{3,80}$/.test(x)) : []);
      return {
        evidence: typeof p.evidence?.ref === 'string' && ID.test(p.evidence.ref) ? { id: p.evidence.ref, v: String(p.evidence.version ?? '') } : null,
        incidents: ids(p.references?.incidentIds),
        custody: ids(p.references?.custodyKeys),
        provenance: ids([p.references?.provenanceProjection])[0] ?? null,
        batch: ids([p.references?.batch])[0] ?? null,
      };
    } catch {
      return null;
    }
  }, [text]);
  if (!refs) return null;
  return (
    <Card title="Provenance and custody references (navigation only; not evaluated here)" level={3}>
      <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs" data-testid="package-references">
        {refs.evidence && <li>Evidence: <a className="mono text-accent hover:underline" href={href('evidence-vault', refs.evidence.id, { v: refs.evidence.v })}>{refs.evidence.id}@{refs.evidence.v}</a></li>}
        {refs.incidents.map((i) => <li key={i}>Incident: <a className="mono text-accent hover:underline" href={href('incident-management', i)}>{i}</a></li>)}
        {refs.custody.map((c) => <li key={c}>Custody: <a className="mono text-accent hover:underline" href={href('chain-of-custody', c)}>{c}</a></li>)}
        {refs.provenance && <li>Provenance: <a className="mono text-accent hover:underline" href={href('evidence-provenance', refs.provenance)}>{refs.provenance}</a></li>}
        {refs.batch && <li>Registry batch: <a className="mono text-accent hover:underline" href={href('registry', refs.batch, { view: 'batches' })}>{refs.batch}</a></li>}
      </ul>
      <p className="mt-1 text-[11px] text-ink-3">Engines G (provenance) and H (completeness) are not ported to the browser; these links open the corresponding synthetic views. Package-supplied references are never treated as verified.</p>
    </Card>
  );
}

function PackageDetail({ id, route }: { id: string; route: Route }) {
  const { adapter, scope, scenario } = useApp();
  const [catalog, reloadCatalog] = useCatalog();
  const [pkg, reload] = useView(() => adapter.getVerificationPackage(scope, id), [adapter, scope.actorId, scope.tenantId, scenario, id]);
  const cat = catalog.state === 'ready' || catalog.state === 'partial' ? catalog.data : null;
  const meta = pkg.state === 'ready' ? pkg.data.meta : null;
  const policyId = cat?.policies.some((p) => p.policyId === route.params.get('policy')) ? route.params.get('policy')! : meta?.defaultPolicy ?? '';
  const trustId = cat?.trustConfigurations.some((c) => c.configId === route.params.get('trust')) ? route.params.get('trust')! : meta?.defaultTrustConfig ?? '';
  const policy = cat?.policies.find((p) => p.policyId === policyId);
  const cfg = cat?.trustConfigurations.find((c) => c.configId === trustId);
  const run = useVerification(pkg.state === 'ready' ? pkg.data.text : null, policy, cfg);
  return (
    <div className="flex flex-col gap-3">
      <a href={href(SLUG)} className="inline-flex items-center gap-1 self-start text-xs text-accent hover:underline"><ArrowLeft aria-hidden="true" size={13} /> Back to Independent Verification</a>
      <ViewStates result={pkg} reload={reload} deniedCapabilities={CAPS} loadingLines={10}>
        {(d) => (
          <Card title={<span className="flex flex-wrap items-center gap-2"><BadgeCheck aria-hidden="true" size={15} />Package {d.meta.id} <SyntheticBadge /></span>} subtitle={d.meta.title}>
            <div className="flex flex-col gap-3" data-package={d.meta.id}>
              <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-xs sm:grid-cols-2 lg:grid-cols-4">
                <KeyValue label="Fixture scenario"><span className="mono">{d.meta.scenario}</span></KeyValue>
                <KeyValue label="Evidence identity"><span className="mono">{d.meta.evidenceRef}</span></KeyValue>
                <KeyValue label="Tenant"><span className="mono">{d.meta.tenant}</span></KeyValue>
                <KeyValue label="Fixture file SHA-256 (catalogue)"><span className="mono break-all">{d.meta.fileSha256}</span></KeyValue>
              </dl>
              {cat ? <PolicyTrustPickers catalog={cat} policyId={policyId} trustId={trustId} onChange={(c) => navigate(href(SLUG, id, { policy: c.policy ?? policyId, trust: c.trust ?? trustId }), { replace: true })} /> : catalog.state !== 'loading' && <Button size="sm" onClick={reloadCatalog}>Reload policies</Button>}
              {!canVerify(scope.actorId) && <Alert tone="info" title="Read-only projection">Your simulated role holds no verify grant; results are still computed locally for inspection.</Alert>}
              <RunResult run={run} name={`verification-${d.meta.id}-${policyId}-${trustId}`} title={`Local verification of ${d.meta.id}`} />
              <References text={d.text} />
            </div>
          </Card>
        )}
      </ViewStates>
    </div>
  );
}

// ------------------------------------------------------------------------------- import (bounded)
function ImportView({ catalog }: { catalog: VerificationCatalogVM }) {
  const { scope } = useApp();
  const [policyId, setPolicyId] = useState(catalog.policies[0]?.policyId ?? '');
  const [trustId, setTrustId] = useState(catalog.trustConfigurations[0]?.configId ?? '');
  const [file, setFile] = useState<{ name: string; text: string } | null>(null);
  const [refused, setRefused] = useState<string | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const run = useVerification(file?.text ?? null, catalog.policies.find((p) => p.policyId === policyId), catalog.trustConfigurations.find((c) => c.configId === trustId));
  const allowed = canVerify(scope.actorId);
  async function onFile(e: ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    setFile(null);
    setRefused(null);
    if (!f) return;
    if (f.size > LIMITS.maxPackageFileBytes) {
      setRefused(`File is ${f.size.toLocaleString('en')} bytes; the bound is ${LIMITS.maxPackageFileBytes.toLocaleString('en')} bytes. It was not read.`);
      return;
    }
    const buf = new Uint8Array(await f.arrayBuffer());
    let text: string;
    try {
      text = new TextDecoder('utf-8', { fatal: true }).decode(buf);
    } catch {
      setRefused('The file is not valid UTF-8 text. It was not parsed.');
      return;
    }
    setFile({ name: f.name.slice(0, 120), text });
  }
  return (
    <div className="flex flex-col gap-3" data-testid="import-view">
      <Alert tone="info" title="Local, ephemeral, bounded import">
        The file is read in this browser only and kept in memory until you leave this view. Nothing is uploaded, stored, executed, fetched or resolved. Bounds: file {LIMITS.maxPackageFileBytes / 1048576} MiB, evidence {LIMITS.maxEvidenceBytes / 1048576} MiB, manifest {LIMITS.maxManifestBytes / 1024} KiB, JSON depth 12, 2048 members per object, {LIMITS.maxProofNodes} proof nodes, {LIMITS.maxChainEntries} chain entries, {LIMITS.maxProcessingMs / 1000} s processing, report {LIMITS.maxReportBytes / 1048576} MiB.
      </Alert>
      <PolicyTrustPickers catalog={catalog} policyId={policyId} trustId={trustId} onChange={(c) => { if (c.policy) setPolicyId(c.policy); if (c.trust) setTrustId(c.trust); }} />
      <div className="flex flex-wrap items-end gap-2">
        <FormField label="Prototype package file (.json)">
          <Input ref={input} type="file" accept=".json,application/json" onChange={onFile} disabled={!allowed} aria-describedby="import-hint" data-testid="import-file" />
        </FormField>
        {file && <Button size="sm" variant="ghost" icon={<RotateCcw aria-hidden="true" size={14} />} onClick={() => { setFile(null); if (input.current) input.current.value = ''; }}>Discard import</Button>}
      </div>
      <p id="import-hint" className="text-[11px] text-ink-3">{allowed ? `Accepted format: ${catalog.packageFormat}. Other formats are reported as unsupported, never as success.` : 'Your simulated role holds no verify grant on CAP-22-01..03; import is disabled.'}</p>
      {refused && <Alert tone="warning" title="Import refused" live="status"><span data-testid="import-refused">{refused}</span></Alert>}
      {file && <><p className="text-xs text-ink-2">Imported <span className="mono">{file.name}</span> ({utf8(file.text).length.toLocaleString('en')} bytes).</p><RunResult run={run} name="verification-imported" title={`Local verification of imported file ${file.name}`} /></>}
    </div>
  );
}

// ------------------------------------------------------------------------------- tamper demo
const STEPS = ['Load', 'Verify', 'Inspect digest', 'Change a byte', 'Recompute', 'Mismatch', 'Affected dimensions', 'Restore', 'Re-verify', 'Reproducible report'] as const;

interface Demo {
  original: string;
  originalSha: string;
  expectedRaw: string;
  evidence: Uint8Array;
}

function TamperDemo({ catalog }: { catalog: VerificationCatalogVM }) {
  const { adapter, scope } = useApp();
  const target = catalog.packages.find((p) => p.scenario === 'VALID');
  const [demo, setDemo] = useState<Demo | null>(null);
  const [step, setStep] = useState(0);
  const [working, setWorking] = useState<Uint8Array | null>(null);
  const [offset, setOffset] = useState(0);
  const [newByte, setNewByte] = useState('38');
  const [runs, setRuns] = useState<{ original?: VerificationReport; tampered?: VerificationReport; restored?: VerificationReport }>({});
  const [workingSha, setWorkingSha] = useState<string | null>(null);
  const [originalCheck, setOriginalCheck] = useState<string | null>(null);
  const policy = catalog.policies.find((p) => p.policyId === 'POL-SYN-LOCAL') ?? catalog.policies[0];
  const cfg = catalog.trustConfigurations.find((c) => c.configId === 'TC-SYN-LAB-A') ?? catalog.trustConfigurations[0];

  const packageWith = (bytes: Uint8Array) => {
    const p = JSON.parse(demo!.original) as { evidence: { bytesBase64: string } };
    p.evidence.bytesBase64 = bytesToBase64(bytes);
    return JSON.stringify(p, null, 2);
  };
  // The original fixture and expected digest never change: re-hash the original after every step.
  useEffect(() => {
    if (!demo) return;
    void sha256(utf8(demo.original)).then((h) => setOriginalCheck(bytesToHex(h)));
  }, [demo, step]);

  if (!target || !policy || !cfg) return <p className="text-sm text-ink-2">The valid synthetic package is not disclosed to this tenant scope; the demonstration needs it.</p>;
  const go = async (n: number) => {
    if (n === 0) {
      const r = await adapter.getVerificationPackage(scope, target.id);
      if (r.state !== 'ready') return;
      const p = JSON.parse(r.data.text) as { evidence: { bytesBase64: string }; manifest: { text: string } };
      const ev = base64ToBytes(p.evidence.bytesBase64);
      const raw = (JSON.parse(p.manifest.text) as { rawSha256: string }).rawSha256;
      setDemo({ original: r.data.text, originalSha: bytesToHex(await sha256(utf8(r.data.text))), expectedRaw: raw, evidence: ev });
      setWorking(new Uint8Array(ev));
      const at = new TextDecoder().decode(ev).indexOf('user=syn.user.17') + 'user=syn.user.1'.length;
      setOffset(at > 0 ? at : 0);
      setRuns({});
      setWorkingSha(null);
    }
    if (n === 1 && demo) setRuns({ original: await verifyPackage(demo.original, policy, cfg) });
    if (n === 2 && working) setWorkingSha(bytesToHex(await sha256(working)));
    if (n === 3 && working) {
      const w = new Uint8Array(working);
      const v = parseInt(newByte, 16);
      if (offset >= 0 && offset < w.length && Number.isInteger(v) && v >= 0 && v <= 255) w[offset] = v;
      setWorking(w);
    }
    if (n === 4 && working) setWorkingSha(bytesToHex(await sha256(working)));
    if (n === 6 && working && demo) {
      const t = await verifyPackage(packageWith(working), policy, cfg);
      setRuns((r) => ({ ...r, tampered: t }));
    }
    if (n === 7 && demo) {
      setWorking(new Uint8Array(demo.evidence));
      setWorkingSha(bytesToHex(await sha256(demo.evidence)));
    }
    if (n === 8 && demo) {
      const rr = await verifyPackage(packageWith(demo.evidence), policy, cfg);
      setRuns((r) => ({ ...r, restored: rr }));
    }
    setStep(n + 1);
  };
  const affected = new Set(runs.tampered && runs.original ? DIMENSIONS.filter((d) => dimensionOutcome(runs.tampered!.checks, d.checks) !== dimensionOutcome(runs.original!.checks, d.checks)).map((d) => d.id) : []);
  const diffAt = demo && working ? working.findIndex((b, i) => b !== demo.evidence[i]) : -1;
  return (
    <div className="flex flex-col gap-3" data-testid="tamper-demo" data-step={step}>
      <Alert tone="info" title="Reproducible tamper demonstration">
        Every step is computed in this browser over a <strong>working copy</strong>. The original fixture {target.id} and its expected digest are never modified; the original is re-hashed after each step.
      </Alert>
      <ol className="flex flex-wrap gap-1 text-[11px]" aria-label="Demonstration progress">
        {STEPS.map((s, i) => <li key={s} aria-current={i === step ? 'step' : undefined} className={i < step ? 'rounded border border-line bg-surface-2 px-2 py-0.5 text-ink-2' : i === step ? 'rounded border border-accent px-2 py-0.5 font-semibold text-ink-1' : 'rounded border border-dashed border-line px-2 py-0.5 text-ink-3'}>{i + 1}. {s}{i < step && <span className="sr-only"> (done)</span>}</li>)}
      </ol>
      {demo && (
        <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-xs sm:grid-cols-2" data-testid="original-identity">
          <KeyValue label="Original fixture file SHA-256 (at load)"><span className="mono break-all">{demo.originalSha}</span></KeyValue>
          <KeyValue label="Original re-hashed now"><span className="mono break-all" data-testid="original-rehash" data-unchanged={originalCheck === demo.originalSha ? 'true' : 'false'}>{originalCheck ?? '…'}</span> {originalCheck === demo.originalSha && <span className="text-ink-2">(unchanged)</span>}</KeyValue>
          <KeyValue label="Expected raw SHA-256 (bound by the manifest)"><span className="mono break-all" data-testid="expected-raw">{demo.expectedRaw}</span></KeyValue>
          <KeyValue label="Working copy SHA-256 (last computed)"><span className="mono break-all" data-testid="working-sha" data-matches={workingSha === null ? 'NOT_COMPUTED' : workingSha === demo.expectedRaw ? 'MATCH' : 'MISMATCH'}>{workingSha ?? 'not computed'}</span> <A04BasisChip basis="BROWSER_COMPUTED" /></KeyValue>
        </dl>
      )}
      {step === 3 && working && (
        <div className="flex flex-wrap items-end gap-2" data-testid="byte-editor">
          <div className="w-32"><FormField label="Byte offset"><Input inputMode="numeric" value={String(offset)} onChange={(e) => setOffset(Math.min(working.length - 1, Math.max(0, Number(e.target.value.replace(/\D/g, '').slice(0, 7)) || 0)))} /></FormField></div>
          <div className="w-32"><FormField label="New value (hex)"><Input value={newByte} onChange={(e) => setNewByte(e.target.value.replace(/[^0-9a-fA-F]/g, '').slice(0, 2))} /></FormField></div>
          <p className="text-xs text-ink-2">Current byte at {offset}: <span className="mono">0x{working[offset]?.toString(16).padStart(2, '0')}</span> (“{String.fromCharCode(working[offset] ?? 32)}”) of {working.length}.</p>
        </div>
      )}
      {step >= 6 && demo && workingSha && (
        <p className={workingSha === demo.expectedRaw ? 'text-xs text-ink-2' : 'text-xs font-semibold text-st-invalid'} data-testid="mismatch" role={workingSha === demo.expectedRaw ? undefined : 'alert'}>
          {workingSha === demo.expectedRaw ? 'Working copy digest matches the expected digest.' : `MISMATCH: SHA-256 of the working copy differs from the digest bound by the manifest (first differing byte at offset ${diffAt}).`}
        </p>
      )}
      {runs.original && step >= 2 && <Card title="Verification of the original" level={3}><DispositionBanner report={runs.original} /></Card>}
      {runs.tampered && step >= 7 && (
        <Card title="Verification of the modified working copy — affected dimensions highlighted" level={3}>
          <div className="flex flex-col gap-2"><DispositionBanner report={runs.tampered} /><DimensionGrid checks={runs.tampered.checks} highlight={affected} /></div>
        </Card>
      )}
      {runs.restored && step >= 9 && <Card title="Re-verification after restore" level={3}><DispositionBanner report={runs.restored} /></Card>}
      {step === 10 && runs.original && runs.tampered && runs.restored && demo && (
        <ExportControls name="tamper-demonstration" content={() => ({
          kind: 'A04 tamper demonstration (prototype)', package: target.id, originalFileSha256: demo.originalSha, expectedRawSha256: demo.expectedRaw,
          modification: { offset, newValueHex: newByte.toLowerCase() }, affectedDimensions: [...affected].sort(),
          original: verificationReportContent(runs.original!), modified: verificationReportContent(runs.tampered!), restored: verificationReportContent(runs.restored!),
        })} printTitle="Tamper demonstration" printBody={() => (
          <>
            <h2 className="text-sm font-semibold">Tamper demonstration on {target.id}</h2>
            <p>Original disposition {runs.original!.disposition}; modified (offset {offset} → 0x{newByte}) {runs.tampered!.disposition}; restored {runs.restored!.disposition}.</p>
            <p>Affected dimensions: {[...affected].join(', ') || 'none'}.</p>
          </>
        )} />
      )}
      <div className="flex flex-wrap gap-2">
        {step < STEPS.length && <Button variant="primary" onClick={() => void go(step)} data-testid="demo-next">{`Step ${step + 1}: ${STEPS[step]}`}</Button>}
        {step > 0 && <Button variant="ghost" icon={<RotateCcw aria-hidden="true" size={14} />} onClick={() => { setStep(0); setDemo(null); setRuns({}); setWorkingSha(null); }}>Start again</Button>}
      </div>
    </div>
  );
}

function TrustView({ catalog }: { catalog: VerificationCatalogVM }) {
  return (
    <div className="flex flex-col gap-3" data-testid="trust-view">
      <Alert tone="warning" title="Synthetic trust configurations only">These configurations are selected independently of any package and exist only for demonstration. None is a production trust anchor. The production trust configuration is <strong>not configured</strong> (PD-04, P24).</Alert>
      {catalog.trustConfigurations.map((c) => (
        <Card key={c.configId} title={<span className="mono">{c.configId}</span>} subtitle={c.label}>
          <div className="flex flex-col gap-1 text-xs text-ink-2" data-trust-config={c.configId}>
            <p>{c.basis}</p>
            <p>Key bindings: {c.keys ? c.keys.bindings.map((b) => `${b.keyRef} (${b.tenant}, ${b.purposes.join('/')}) ${b.publicKeyHex.slice(0, 16)}…`).join('; ') : 'none (no key trust store)'}</p>
            <p>Merkle checkpoints: {c.merkleCheckpoints.length ? c.merkleCheckpoints.map((m) => `${m.batchRef} size ${m.treeSize} root ${m.root.slice(0, 12)}…`).join('; ') : 'none'}</p>
            <p>Chain checkpoints: {c.chainCheckpoints.length ? c.chainCheckpoints.map((m) => `${m.stream}/${m.epoch} length ${m.length}`).join('; ') : 'none'}</p>
            <p>External references: {c.external.length ? c.external.map((e) => `chain ${e.chainId} contract ${e.contractAddress.slice(0, 12)}… (${e.basis})`).join('; ') : 'none'}</p>
          </div>
        </Card>
      ))}
      <Card title="Policies">
        <ul className="flex flex-col gap-1 text-xs text-ink-2">{catalog.policies.map((p) => <li key={p.policyId}><span className="mono">{p.policyId}</span> {p.version}: required {p.requiredChecks.join(', ')}. Approved Registry representation: none (OD-K-6).</li>)}</ul>
      </Card>
      <p className="text-xs text-ink-3">Outcome vocabulary: {CHECK_OUTCOME.values.join(', ')}. Dispositions: {DISPOSITION.values.join(', ')}.</p>
    </div>
  );
}

function PlatformNote() {
  const [ok, setOk] = useState<boolean | null>(null);
  useEffect(() => {
    void ed25519Supported().then(setOk);
  }, []);
  if (ok !== false) return null;
  return <Alert tone="warning" title="Ed25519 is not available in this browser context">Signature checks will be reported as INDETERMINATE / PLATFORM_UNSUPPORTED, never as valid.</Alert>;
}

export function IndependentVerificationSection({ route }: { route: Route }) {
  const [catalog, reload] = useCatalog();
  if (route.detail) return <PackageDetail id={route.detail} route={route} />;
  const v = route.params.get('view');
  const view = v === 'import' || v === 'tamper' || v === 'trust' ? v : 'packages';
  return (
    <div className="flex flex-col gap-3">
      <A04Boundary>All cryptographic checks are actual computations in this browser over synthetic packages. No Registry, RPC or blockchain is read; package-supplied keys, roots and commitments are never trusted; the production trust configuration is not configured. Prototype package format, not P24.</A04Boundary>
      <PlatformNote />
      <ViewNav label="Independent Verification views" active={view} items={[
        { id: 'packages', label: 'Packages', to: href(SLUG) },
        { id: 'import', label: <span className="inline-flex items-center gap-1"><FileUp aria-hidden="true" size={13} />Import package</span>, to: href(SLUG, null, { view: 'import' }) },
        { id: 'tamper', label: 'Tamper demonstration', to: href(SLUG, null, { view: 'tamper' }) },
        { id: 'trust', label: 'Trust configurations', to: href(SLUG, null, { view: 'trust' }) },
      ]} />
      <ViewStates result={catalog} reload={reload} deniedCapabilities={CAPS} loadingLines={6}>
        {(c) => (
          <>
            {view === 'packages' && <PackageList catalog={c} />}
            {view === 'import' && <ImportView catalog={c} />}
            {view === 'tamper' && <TamperDemo catalog={c} />}
            {view === 'trust' && <TrustView catalog={c} />}
            <p className="text-[11px] text-ink-3">Outcome basis legend: <A04BasisChip basis="BROWSER_COMPUTED" /> <A04BasisChip basis="TRUSTED_CONFIG_COMPARISON" /> <A04BasisChip basis="POLICY" /> <A04BasisChip basis="NOT_EVALUATED" /> · <TokenBadge vocab={CHECK_OUTCOME} value="NOT_APPLICABLE" context="example" /></p>
          </>
        )}
      </ViewStates>
    </div>
  );
}
