/**
 * DASH-08 Artificial Intelligence (M18 ML, M19 NLP, M20 LLM/RAG) over SYNTHETIC fixtures shaped like
 * the published B01/B02/B03 contracts. Three distinct, independently navigable views. No model is
 * deployed in or invoked by this frontend; no external AI service is called. Genuine LLM inference
 * is UNAVAILABLE (PD-06/PD-07). AI output is advisory: it never overrides a deterministic
 * cryptographic failure and has no execution authority or security-action control.
 */
import { useState } from 'react';
import { ArrowLeft, BrainCircuit } from 'lucide-react';
import { useApp } from '../app/AppContext';
import { useView } from '../app/useView';
import { href, navigate, type Route } from '../app/router';
import { ViewStates } from '../components/ViewStates';
import { Card } from '../components/ui/Card';
import { DataTable } from '../components/ui/DataTable';
import { FilterBar } from '../components/ui/FilterBar';
import { Input, SearchInput, Select } from '../components/ui/Input';
import { FormField } from '../components/ui/FormField';
import { Button } from '../components/ui/Button';
import { Alert } from '../components/ui/Alert';
import { SyntheticBadge } from '../components/ui/StatusBadge';
import { SimulatedActionDialog } from './SimulatedActionDialog';
import { KeyValue, TokenBadge } from '../components/forensic/Forensic';
import { DeterministicPrecedence, SpanHighlighter, SyntheticBoundary, ViewNav } from '../components/a03/A03';
import {
  AI_KINDS, AI_KIND_META, AVAILABILITY, CITATION_STATUS, CLAIM_KIND, JOB_STATE, LLM_OUTCOME, LLM_OUTCOME_TO_STATE, ML_DECISION, ML_POLICIES, NLP_ASSERTION,
  NLP_CONFIDENCE_SEMANTICS, NLP_METHOD, NLP_STATUS, REVIEW_REQUIREMENT, SUPPORT_STATE, isUnsupportedClaim, resolveLlmOutcome, type AiKind,
} from '../domain/a03';
import type { AiJobVM, AiQuery, LlmResultVM, MlPublishedMetricVM, MlResultVM, NlpResultVM } from '../domain/a03ViewModels';
import { projectAction } from '../domain/permissions';
import { A03_CAPS, hasA03Projection } from '../domain/a03Capabilities';

const SLUG = 'artificial-intelligence';
type AiView = 'overview' | AiKind;
const LIST_KEYS = ['view', 'q', 'model', 'case', 'status', 'reason', 'from', 'to'];
const REQUEST_CAP: Record<AiKind, string> = { ml: 'CAP-18-02', nlp: 'CAP-19-01', llm: 'CAP-20-01' };
const KIND_TITLE: Record<AiKind, string> = { ml: 'ML', nlp: 'NLP', llm: 'LLM / RAG' };

export function aiQueryFromParams(p: URLSearchParams): AiQuery {
  const date = (v: string | null) => (v && /^\d{4}-\d{2}-\d{2}$/.test(v) && !Number.isNaN(Date.parse(v)) ? v : '');
  return {
    text: (p.get('q') ?? '').slice(0, 200),
    model: (p.get('model') ?? '').slice(0, 60),
    caseId: (p.get('case') ?? '').match(/^INC-[A-Z0-9-]{3,40}$/)?.[0] ?? '',
    status: JOB_STATE.values.includes(p.get('status') as never) ? (p.get('status') as string) : '',
    reason: (p.get('reason') ?? '').match(/^[A-Za-z0-9_ -]{1,80}$/)?.[0] ?? '',
    from: date(p.get('from')),
    to: date(p.get('to')),
  };
}
const toParams = (q: AiQuery, view: string): Record<string, string> => ({ view, q: q.text, model: q.model, case: q.caseId, status: q.status, reason: q.reason, from: q.from, to: q.to });
function parseView(p: URLSearchParams): AiView {
  const v = p.get('view');
  return v === 'ml' || v === 'nlp' || v === 'llm' ? v : 'overview';
}

const REASONS: Record<AiKind, string[]> = {
  ml: ['NEAR_DECISION_THRESHOLD', 'UNSEEN_EVENT_TYPES_DOMINANT', 'INTEGRITY_FAILURE_TAKES_PRECEDENCE', 'MODEL_UNAVAILABLE'],
  nlp: ['STATISTICAL_MODEL_UNAVAILABLE_DETERMINISTIC_FALLBACK', 'Input without sentence boundaries above the fixture cap'],
  llm: ['MODEL_UNAVAILABLE', 'INTEGRITY_FAILURE', 'INSUFFICIENT_EVIDENCE'],
};

function MlMetricsTable({ rows }: { rows: MlPublishedMetricVM[] }) {
  return (
    <DataTable caption="B01 published held-out results (research reference; not deployed models)" captionVisible dense rows={rows} rowKey={(r) => `${r.dataset}-${r.model}`} columns={[
      { key: 'd', header: 'Dataset', rowHeader: true, render: (r) => <span className="mono">{r.dataset}</span> },
      { key: 'm', header: 'Model', render: (r) => <span className="mono">{r.model}</span> },
      { key: 't', header: 'Threshold', render: (r) => <span className="tabular-nums">{r.threshold}</span> },
      { key: 'p', header: 'PR-AUC', render: (r) => <span className="tabular-nums">{r.prAuc}</span> },
      { key: 'f', header: 'F1', render: (r) => <span className="tabular-nums">{r.f1}</span> },
    ]} />
  );
}

function AiOverview() {
  const { adapter, scope, scenario } = useApp();
  const [result, reload] = useView(() => adapter.getAiAvailability(scope), [adapter, scope.actorId, scope.tenantId, scenario]);
  return (
    <ViewStates result={result} reload={reload} deniedCapabilities={[...A03_CAPS.ai]} loadingLabel="Loading model availability">
      {({ items, mlMetrics }) => (
        <div className="flex flex-col gap-3">
          <p className="text-xs text-ink-2">ML, NLP and LLM/RAG are separate disciplines, with different contracts, availability and evidence of scientific performance. They are not presented as equivalent.</p>
          <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
            {items.map((a) => (
              <Card key={a.kind} title={<span className="flex items-center gap-2">{KIND_TITLE[a.kind]} · {AI_KIND_META[a.kind].label}</span>} subtitle={`${AI_KIND_META[a.kind].module} · ${AI_KIND_META[a.kind].contract}`}>
                <div className="flex flex-col gap-2 text-xs" data-availability={a.kind}>
                  <span className="flex flex-wrap items-center gap-2">Model: <TokenBadge vocab={AVAILABILITY} value={a.model} context={`${KIND_TITLE[a.kind]} model availability`} />{a.index !== null && <>Index: <TokenBadge vocab={AVAILABILITY} value={a.index} context="Retrieval index availability" /></>}</span>
                  <span className="text-ink-2"><span className="mono text-ink-1">{a.research.status}</span> — {a.research.summary}</span>
                  <span className="mono break-all text-[11px] text-ink-3">{a.research.source}</span>
                  <ul className="list-disc pl-4 text-ink-2">{a.limitations.map((l) => <li key={l}>{l}</li>)}</ul>
                  <a className="self-start text-accent hover:underline" href={href(SLUG, null, { view: a.kind })}>Open {KIND_TITLE[a.kind]} view</a>
                </div>
              </Card>
            ))}
          </div>
          {mlMetrics.length > 0 && <Card title="ML research reference" level={3}><MlMetricsTable rows={mlMetrics} /><p className="mt-2 text-[11px] text-ink-3">Status PRELIMINARY_RESEARCH_REFERENCE; test splits spent; PD-06/PD-07 unresolved. These figures describe published research runs, not any model in this application.</p></Card>}
        </div>
      )}
    </ViewStates>
  );
}

function JobList({ kind, route }: { kind: AiKind; route: Route }) {
  const { adapter, scope, scenario } = useApp();
  const query = aiQueryFromParams(route.params);
  const [requesting, setRequesting] = useState(false);
  const [result, reload] = useView(() => adapter.listAiJobs(scope, kind, query), [adapter, scope.actorId, scope.tenantId, scenario, kind, JSON.stringify(query)]);
  const update = (patch: Partial<AiQuery>) => navigate(href(SLUG, null, toParams({ ...query, ...patch }, kind)), { replace: true });
  const active = Object.entries(toParams(query, kind)).filter(([k, v]) => k !== 'view' && v).length;
  const req = projectAction(scope.actorId, REQUEST_CAP[kind], 'request');
  return (
    <div className="flex flex-col gap-3" data-ai-view={kind}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs text-ink-2">{KIND_TITLE[kind]} jobs (SM-12) shaped like <span className="mono">{AI_KIND_META[kind].contract}</span> from {AI_KIND_META[kind].source}. {kind === 'llm' ? 'Genuine LLM inference is unavailable; no response is simulated as genuine.' : 'No model ran; results are fixtures.'}</p>
        <Button size="sm" disabledReason={req.allowed ? undefined : req.reason} onClick={() => setRequesting(true)}>Request {KIND_TITLE[kind]} job (simulated)</Button>
      </div>
      {requesting && <SimulatedActionDialog open onClose={() => setRequesting(false)} title={`Request ${KIND_TITLE[kind]} job (simulated)`} capabilityId={REQUEST_CAP[kind]} operation="request" targetId={`${kind}-job`} askExpiry={false} />}
      <FilterBar label={`${KIND_TITLE[kind]} job filters`} activeCount={active} onReset={() => navigate(href(SLUG, null, { view: kind }), { replace: true })} summary={result.state === 'ready' || result.state === 'partial' ? `${result.data.length} jobs match` : undefined}>
        <SearchInput label={`Search ${KIND_TITLE[kind]} jobs by ID or purpose`} placeholder="Job ID, purpose" value={query.text} onChange={(v) => update({ text: v })} className="w-full sm:w-56" />
        <div className="w-full sm:w-40"><FormField label="Model / recipe"><Input value={query.model} onChange={(e) => update({ model: e.target.value.slice(0, 60) })} placeholder={kind === 'ml' ? 'RF, BGL…' : kind === 'nlp' ? 'fallback…' : 'baseline…'} /></FormField></div>
        <div className="w-full sm:w-36"><FormField label="Case"><Select value={query.caseId} onChange={(e) => update({ caseId: e.target.value })} options={[{ value: '', label: 'Any' }, { value: 'INC-SYN-0007', label: 'INC-SYN-0007' }, { value: 'INC-SYN-0006', label: 'INC-SYN-0006' }]} /></FormField></div>
        <div className="w-full sm:w-36"><FormField label="Status (SM-12)"><Select value={query.status} onChange={(e) => update({ status: e.target.value })} options={[{ value: '', label: 'Any' }, ...JOB_STATE.values.map((s) => ({ value: s, label: JOB_STATE.meta[s].label }))]} /></FormField></div>
        <div className="w-full sm:w-56"><FormField label="Unsupported / abstention reason"><Select value={query.reason} onChange={(e) => update({ reason: e.target.value })} options={[{ value: '', label: 'Any' }, ...REASONS[kind].map((r) => ({ value: r, label: r }))]} /></FormField></div>
        <div className="w-full sm:w-36"><FormField label="From"><Input type="date" value={query.from} onChange={(e) => update({ from: e.target.value })} /></FormField></div>
        <div className="w-full sm:w-36"><FormField label="To"><Input type="date" value={query.to} onChange={(e) => update({ to: e.target.value })} /></FormField></div>
      </FilterBar>
      <ViewStates result={result} reload={reload} deniedCapabilities={[...A03_CAPS[kind]]} emptyTitle={`No permitted ${KIND_TITLE[kind]} jobs`} emptyBody={<p>No permitted job or no applicable model in this scope. Request options depend on the simulated role.</p>} loadingLines={6}>
        {(jobs) => jobs.length === 0 ? <p className="rounded-lg border border-line p-4 text-center text-sm text-ink-2" data-state="no-match">No jobs match the current filters.</p> : (
          <DataTable caption={`Synthetic ${KIND_TITLE[kind]} jobs`} dense rows={jobs} rowKey={(j) => j.id} columns={[
            { key: 'id', header: 'Job', rowHeader: true, render: (j) => <a className="mono text-accent hover:underline" href={href(SLUG, j.id, toParams(query, kind))} data-job-link={j.id}>{j.id}</a> },
            { key: 's', header: 'State', render: (j) => <TokenBadge vocab={JOB_STATE} value={j.state} context="Job state" /> },
            { key: 'o', header: 'Result', render: (j) => <JobOutcomeBadge job={j} /> },
            { key: 'm', header: 'Model / recipe', render: (j) => <span className="text-xs text-ink-2">{j.modelOrRecipe}</span> },
            { key: 'r', header: 'Reason', render: (j) => <span className="mono text-[11px] text-ink-2">{j.reason ?? '—'}</span> },
            { key: 'c', header: 'Case', render: (j) => (j.caseId ? <a className="mono text-[11px] text-accent hover:underline" href={href('incident-management', j.caseId)}>{j.caseId}</a> : '—') },
            { key: 'rv', header: 'Review', render: (j) => <span className="text-xs text-ink-2">{j.review.state.replace(/_/g, ' ').toLowerCase()}</span> },
          ]} />
        )}
      </ViewStates>
    </div>
  );
}

function JobOutcomeBadge({ job }: { job: AiJobVM }) {
  if (job.kind === 'ml') return job.ml ? <TokenBadge vocab={ML_DECISION} value={job.ml.decision} context="ML decision" /> : <span className="text-ink-3">—</span>;
  if (job.kind === 'nlp') return job.nlp ? <TokenBadge vocab={NLP_STATUS} value={job.nlp.status} context="NLP status" /> : <span className="text-ink-3">—</span>;
  if (!job.llm) return <span className="text-ink-3">—</span>;
  const r = resolveLlmOutcome(job.llm.outcomes);
  return <TokenBadge vocab={LLM_OUTCOME} value={r.outcome} context="LLM outcome" />;
}

const fmt = (n: number | null) => (n === null ? 'null' : String(n));

function MlResult({ r }: { r: MlResultVM }) {
  const policy = ML_POLICIES[r.policyId];
  const probability = r.calibratedProbability !== null;
  return (
    <div className="flex flex-col gap-3" data-ml-decision={String(r.decision)}>
      <Alert tone="info" title="Advisory model output">ML confidence is not evidence integrity, and an anomaly is not an established attack. Authority: <span className="mono">{r.authority}</span> · integrity override: <span className="mono">{String(r.integrityOverride)}</span>.</Alert>
      <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-xs sm:grid-cols-2 lg:grid-cols-4">
        <KeyValue label="Decision"><TokenBadge vocab={ML_DECISION} value={r.decision} context="ML decision" /></KeyValue>
        <KeyValue label="Model / version"><span className="mono">{r.modelFamily} · {r.modelVersion}</span></KeyValue>
        <KeyValue label="Dataset / cohort"><span className="mono">{r.dataset}</span> · {r.cohort}</KeyValue>
        <KeyValue label="Contract"><span className="mono">{r.contract}</span></KeyValue>
        <KeyValue label="Score semantics"><span data-testid="score-semantics">{r.scoreSemantics}</span></KeyValue>
        <KeyValue label="Raw score">{fmt(r.rawScore)}</KeyValue>
        <KeyValue label="Calibrated probability">{probability ? fmt(r.calibratedProbability) : <span className="text-ink-3">Not a probability for this model family</span>}</KeyValue>
        <KeyValue label="Threshold">{fmt(r.threshold)}</KeyValue>
      </dl>
      <div className={`rounded-md border px-3 py-2 text-xs ${r.policyId === 'b01-abstention-v1' ? 'border-st-missing/50' : 'border-st-uncertain/50'}`} data-testid="ml-policy" data-policy={r.policyId}>
        <p className="font-semibold text-ink-1">Policy: {policy.label}</p>
        <p className="mono text-[11px] text-ink-3">{policy.status}</p>
        <p className="text-ink-2">{policy.note}</p>
      </div>
      <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-xs sm:grid-cols-3">
        <KeyValue label="Unseen event share">{fmt(r.uncertainty.unseenEventShare)}</KeyValue>
        <KeyValue label="Extrapolated features">{r.uncertainty.extrapolatedFeatures.join(', ') || '—'}</KeyValue>
        <KeyValue label="Near threshold band">{r.uncertainty.nearThresholdBand === null ? 'null' : String(r.uncertainty.nearThresholdBand)}</KeyValue>
      </dl>
      <p className="text-xs text-ink-2">Reason codes: {r.reasonCodes.map((c) => <span key={c} className="mono mr-2 rounded bg-surface-2 px-1 text-ink-1" data-reason-code={c}>{c}</span>)}</p>
      {r.featureContext.length > 0 && (
        <div className="text-xs">
          <p className="font-semibold text-ink-1">Feature context</p>
          <p className="text-ink-3">Deviation from training medians; descriptive context, not causal attribution.</p>
          <ul className="list-disc pl-5 text-ink-2">{r.featureContext.map((f) => <li key={f.feature}>{f.feature}: {f.deviation}</li>)}</ul>
        </div>
      )}
    </div>
  );
}

function NlpResult({ r }: { r: NlpResultVM }) {
  const [sel, setSel] = useState<string | null>(null);
  const selected = r.mentions.find((m) => m.id === sel) ?? null;
  return (
    <div className="flex flex-col gap-3" data-nlp-status={String(r.status)}>
      <Alert tone="info" title="Extraction is not verification">Every mention is a textual assertion (<span className="mono">TEXTUAL_ASSERTION_UNVERIFIED</span>). Extracted indicators are not classified as malicious, and severity, exploitability or existence of referenced vulnerabilities are not verified.</Alert>
      <p className="flex flex-wrap items-center gap-2 text-xs text-ink-2">Status: <TokenBadge vocab={NLP_STATUS} value={r.status} context="NLP status" /> · document <span className="mono">{r.documentRef}</span> · contract <span className="mono">{r.contract}</span></p>
      {r.fallbacks.length > 0 && <Alert tone="warning" title="Fallback in effect">{r.fallbacks.map((f) => <span key={f} className="mono mr-2">{f}</span>)} PARTIAL mapping onto SM-12 is open decision B02-PD-02.</Alert>}
      {r.extractionErrors.length > 0 && <Alert tone="error" title="Extraction error">{r.extractionErrors.map((e) => <p key={e}>{e}</p>)}</Alert>}
      {r.text && (
        <div>
          <h3 className="mb-1 text-xs font-semibold text-ink-2">Source text (untrusted; rendered as text, never as HTML). Select a highlighted span.</h3>
          <SpanHighlighter text={r.text} spans={r.mentions.map((m) => ({ id: m.id, start: m.start, end: m.end, label: m.type }))} selected={sel} onSelect={setSel} />
        </div>
      )}
      {selected && (
        <div className="rounded-md border border-accent/50 px-3 py-2 text-xs" data-testid="span-detail" data-span={selected.id}>
          <p className="font-semibold text-ink-1">{selected.id} · {selected.type} · characters {selected.start}–{selected.end}</p>
          <p className="mono break-all text-ink-2">“{selected.text}”</p>
          {selected.note && <p className="text-ink-2">{selected.note}</p>}
        </div>
      )}
      {r.mentions.length > 0 && (
        <DataTable caption="Mentions with spans, method, confidence semantics and assertion context" captionVisible dense rows={r.mentions} rowKey={(m) => m.id} columns={[
          { key: 'id', header: 'Span', rowHeader: true, render: (m) => <button type="button" className="mono text-accent hover:underline" onClick={() => setSel(m.id)}>{m.id} [{m.start}–{m.end}]</button> },
          { key: 't', header: 'Type', render: (m) => <span className="mono text-[11px]">{m.type}{m.isIndicator ? ' (indicator)' : ''}</span> },
          { key: 'x', header: 'Text', render: (m) => <span className="mono block max-w-[18rem] break-all text-[11px] text-ink-2">{m.text}</span> },
          { key: 'm', header: 'Method', render: (m) => <TokenBadge vocab={NLP_METHOD} value={m.method} context="Method" /> },
          { key: 'c', header: 'Confidence', render: (m) => <span className="flex flex-col gap-0.5"><span className="tabular-nums">{m.confidence ?? '—'}</span><TokenBadge vocab={NLP_CONFIDENCE_SEMANTICS} value={m.confidenceSemantics} context="Confidence semantics" /></span> },
          { key: 'a', header: 'Assertion / context', render: (m) => <span className="flex flex-wrap gap-1">{m.assertion.map((a, i) => <TokenBadge key={i} vocab={NLP_ASSERTION} value={a} context="Assertion" />)}</span> },
        ]} />
      )}
      <Card title="Proposed relations (explicit predicate only)" level={3}>
        {r.relations.length === 0 ? <p className="text-xs text-ink-3">No relation was proposed. Co-occurrence alone never creates a relation.</p> : (
          <ul className="flex flex-col gap-1 text-xs">{r.relations.map((x) => <li key={x.id} className="text-ink-2" data-relation={x.id}><span className="mono text-ink-1">{x.subject}</span> —{x.predicate}→ <span className="mono text-ink-1">{x.object}</span> · cue “{x.cue}” · <span className="mono">{x.lifecycle}</span></li>)}</ul>
        )}
      </Card>
      {r.documentReferences.length > 0 && <p className="text-xs text-ink-2">Document references: {r.documentReferences.map((d) => <span key={d.id} className="mono mr-2">{d.scheme} {d.id} ({d.status})</span>)} — no live NVD or ATT&amp;CK lookup; no severity is shown.</p>}
      <p className="text-[11px] text-ink-3">Known B02 limitation: documents without sentence boundaries take quadratic time and output; a service must cap or chunk input (about 20k characters).</p>
    </div>
  );
}

function LlmResult({ r, job }: { r: LlmResultVM; job: AiJobVM }) {
  const { scope } = useApp();
  const [action, setAction] = useState<'approve' | 'withhold' | 'review' | null>(null);
  const resolved = resolveLlmOutcome(r.outcomes);
  const mapped = resolved.outcome ? LLM_OUTCOME_TO_STATE[resolved.outcome] : null;
  const approve = projectAction(scope.actorId, 'CAP-20-02', 'approve', { principalId: scope.principalId, requesterId: job.requestedBy });
  const review = projectAction(scope.actorId, 'CAP-20-02', 'review');
  const unsupported = r.claims.filter((c) => isUnsupportedClaim(c));
  return (
    <div className="flex flex-col gap-3" data-llm-generator={r.generator}>
      {r.generator === 'NONE' && <Alert tone="warning" title="No response exists">{r.note}</Alert>}
      {r.generator === 'EXTRACTIVE_BASELINE_NOT_LLM' && <Alert tone="info" title="Extractive baseline — not LLM">{r.note}</Alert>}
      {r.generator === 'SIMULATED_VALIDATION_FIXTURE' && <Alert tone="warning" title="Simulated validation fixture — not a genuine LLM response">{r.note}</Alert>}
      <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-xs sm:grid-cols-2 lg:grid-cols-4">
        <KeyValue label="Outcome (by B03 precedence)"><TokenBadge vocab={LLM_OUTCOME} value={resolved.outcome} context="LLM outcome" /></KeyValue>
        <KeyValue label="SM-12 mapping (B03 OUTCOME_TO_STATE)">{mapped ? <TokenBadge vocab={JOB_STATE} value={mapped} /> : '—'}</KeyValue>
        <KeyValue label="All reported outcomes"><span className="mono text-[11px]">{r.outcomes.map(String).join(', ')}</span></KeyValue>
        <KeyValue label="Review requirement"><TokenBadge vocab={REVIEW_REQUIREMENT} value={r.reviewRequirement} context="Review" className="lg:whitespace-normal" /></KeyValue>
        <KeyValue label="Retrieval index"><TokenBadge vocab={AVAILABILITY} value={r.retrieval.index} context="Index" /></KeyValue>
        <KeyValue label="Retrieved (authorized)">{r.retrieval.retrieved.filter((x) => x.authorized).map((x) => <span key={`${x.ref}-${x.chunk}`} className="mono mr-2">{x.ref}#{x.chunk}</span>)}</KeyValue>
        <KeyValue label="Unsupported claims"><span data-testid="unsupported-count">{unsupported.length}</span> of {r.claims.length}</KeyValue>
      </dl>
      {r.claims.length > 0 && (
        <p className="text-xs text-ink-3" data-testid="citation-semantics">A valid citation is not proof of semantic claim support: it shows only that the cited span exists, is authorized and matches the quoted text. Claims without a valid citation are marked unsupported.</p>
      )}
      {r.claims.length > 0 && (
        <ul className="flex flex-col gap-2" data-testid="claims">
          {r.claims.map((c) => {
            const unsup = isUnsupportedClaim(c);
            return (
              <li key={c.id} className={`flex flex-col gap-1 rounded-md border px-3 py-2 text-xs ${unsup ? 'border-st-missing/60' : 'border-line'}`} data-claim={c.id} data-unsupported={unsup ? 'true' : 'false'}>
                <span className="flex flex-wrap items-center gap-2">
                  <span className="mono text-ink-3">{c.id}</span>
                  <TokenBadge vocab={CLAIM_KIND} value={c.kind} context="Claim kind" />
                  <TokenBadge vocab={SUPPORT_STATE} value={c.support} context="Support" />
                  {unsup && <span className="font-semibold text-st-missing">Unsupported claim</span>}
                </span>
                <p className="text-ink-1">{c.text}</p>
                <p className="text-ink-3">{c.uncertainty}</p>
                {c.citations.length === 0 ? <p className="text-ink-3">No citation.</p> : (
                  <ul className="flex flex-col gap-1">
                    {c.citations.map((k) => (
                      <li key={k.id} className="flex flex-wrap items-center gap-2 border-l-2 border-line pl-2" data-citation={k.id} data-citation-status={String(k.status)}>
                        <TokenBadge vocab={CITATION_STATUS} value={k.status} context="Citation" />
                        <span className="mono text-ink-2">{k.evidence}#{k.chunk} [{k.span[0]}–{k.span[1]}]</span>
                        {k.quote && <span className="text-ink-3">“{k.quote}”</span>}
                      </li>
                    ))}
                  </ul>
                )}
              </li>
            );
          })}
        </ul>
      )}
      {r.claims.length > 0 && (
        <Card title="Human review (simulated)" level={3}>
          <p className="mb-2 text-xs text-ink-2">Review state: <span className="mono">{job.review.state}</span>. The model has no execution authority and cannot approve itself. Decisions below are simulated requests and change nothing.</p>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" disabledReason={approve.allowed ? undefined : approve.reason} onClick={() => setAction('approve')}>Approve draft (simulated)</Button>
            <Button size="sm" variant="secondary" disabledReason={approve.allowed ? undefined : approve.reason} onClick={() => setAction('withhold')}>Withhold draft (simulated)</Button>
            <Button size="sm" variant="secondary" disabledReason={review.allowed ? undefined : review.reason} onClick={() => setAction('review')}>Record review note (simulated)</Button>
          </div>
          {action && <SimulatedActionDialog open onClose={() => setAction(null)} title={`${action === 'approve' ? 'Approve' : action === 'withhold' ? 'Withhold' : 'Review'} ${job.id} (simulated)`} capabilityId="CAP-20-02" operation={action === 'review' ? 'review' : 'approve'} targetId={job.id} requesterId={action === 'review' ? undefined : job.requestedBy} askExpiry={false} />}
        </Card>
      )}
    </div>
  );
}

function JobDetail({ id, route }: { id: string; route: Route }) {
  const { adapter, scope, scenario } = useApp();
  const [result, reload] = useView(() => adapter.getAiJob(scope, id), [adapter, scope.actorId, scope.tenantId, scenario, id]);
  const listParams = Object.fromEntries([...route.params.entries()].filter(([k]) => LIST_KEYS.includes(k)));
  return (
    <div className="flex flex-col gap-3">
      <ViewStates result={result} reload={reload} deniedCapabilities={[...A03_CAPS.ai]} loadingLines={10}>
        {(j) => (
          <div className="flex flex-col gap-3" data-job={j.id} data-kind={j.kind}>
            <a href={href(SLUG, null, { ...listParams, view: j.kind })} className="inline-flex items-center gap-1 self-start text-xs text-accent hover:underline"><ArrowLeft aria-hidden="true" size={13} /> Back to {KIND_TITLE[j.kind]} jobs (filters preserved)</a>
            <Card title={<span className="flex flex-wrap items-center gap-2"><BrainCircuit aria-hidden="true" size={15} />{KIND_TITLE[j.kind]} job {j.id} <SyntheticBadge /></span>} subtitle={`${j.purpose} · requested by ${j.requestedBy} at ${j.requestedAt} · fixture ${j.fixture}`} actions={<TokenBadge vocab={JOB_STATE} value={j.state} context="Job state" />}>
              <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-xs sm:grid-cols-2 lg:grid-cols-4">
                <KeyValue label="Model / recipe">{j.modelOrRecipe}</KeyValue>
                <KeyValue label="Case">{j.caseId ? <a className="mono text-accent hover:underline" href={href('incident-management', j.caseId)}>{j.caseId}</a> : '—'}</KeyValue>
                <KeyValue label="Reason">{j.reason ? <span className="mono">{j.reason}</span> : '—'}</KeyValue>
                <KeyValue label="Review"><TokenBadge vocab={REVIEW_REQUIREMENT} value={j.review.requirement} context="Review requirement" className="lg:whitespace-normal" /></KeyValue>
              </dl>
            </Card>
            <DeterministicPrecedence subject="the job inputs" inputs={j.inputs.map((i) => ({ ref: i.ref, outcome: i.deterministic }))} />
            <Card title="Result" level={3}>
              {j.kind === 'ml' && (j.ml ? <MlResult r={j.ml} /> : <p className="text-xs text-ink-3">No result.</p>)}
              {j.kind === 'nlp' && (j.nlp ? <NlpResult r={j.nlp} /> : <p className="text-xs text-ink-3">No result.</p>)}
              {j.kind === 'llm' && (j.llm ? <LlmResult r={j.llm} job={j} /> : <p className="text-xs text-ink-3">No result.</p>)}
            </Card>
          </div>
        )}
      </ViewStates>
    </div>
  );
}

export function AiSection({ route }: { route: Route }) {
  const { scope } = useApp();
  if (route.detail) return <JobDetail id={route.detail} route={route} />;
  const view = parseView(route.params);
  const q = aiQueryFromParams(route.params);
  return (
    <div className="flex flex-col gap-3">
      <SyntheticBoundary>No model is deployed in or invoked by this frontend and no external AI service is called. ML, NLP and LLM results are fixtures shaped like the published B01, B02 and B03 contracts. No AI output overrides a deterministic cryptographic failure.</SyntheticBoundary>
      <ViewNav label="Artificial intelligence views" active={view} items={[
        { id: 'overview', label: 'Availability', to: href(SLUG) },
        ...AI_KINDS.map((k) => ({ id: k, label: KIND_TITLE[k], to: href(SLUG, null, toParams(view === k ? q : aiQueryFromParams(new URLSearchParams()), k)), hidden: !hasA03Projection(scope.actorId, A03_CAPS[k]) })),
      ]} />
      {view === 'overview' ? <AiOverview /> : <JobList key={view} kind={view} route={route} />}
    </div>
  );
}
