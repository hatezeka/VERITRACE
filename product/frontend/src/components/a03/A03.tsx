/**
 * Shared A03 presentation components (DASH-06..09). All untrusted strings are rendered as React
 * text; nothing here uses innerHTML, creates links from indicator values, or fetches anything.
 */
import { useState, type ReactNode } from 'react';
import { ShieldAlert, ShieldQuestion } from 'lucide-react';
import { TokenBadge, TonePill } from '../forensic/Forensic';
import { cn } from '../ui/cn';
import {
  FACTOR_STATE, PROOF_GATE, TRUST_DIMENSION_LABEL, VALUE_BASIS, applyDeterministicPrecedence, defang, guardGenuineState, parseToken,
  type DeterministicInput,
} from '../../domain/a03';
import type { Vocab } from '../../domain/forensics';
import type { TrustVectorVM } from '../../domain/a03ViewModels';
import { RiskBadge } from '../ui/StatusBadge';
import { href } from '../../app/router';

/** Where a value came from. */
export function ValueBasisChip({ basis }: { basis: unknown }) {
  const p = parseToken(VALUE_BASIS, basis);
  const label = p.value ? VALUE_BASIS.meta[p.value].label : 'Unknown basis';
  return (
    <span data-value-basis={p.value ?? 'UNKNOWN'} title={p.value ? VALUE_BASIS.meta[p.value].description : undefined} className="inline-flex items-center rounded border border-dashed border-line px-1.5 py-px text-[10.5px] text-ink-3">
      <span className="sr-only">Basis: </span>
      {label}
    </span>
  );
}

/**
 * State badge that refuses VERIFIED / ANCHORED / RESOLVED_MATCHED_EFFECT / APPROVED unless the basis
 * is a genuine observation. A refused claim is shown explicitly, never as success.
 */
export function GuardedStateBadge<K extends string>({ vocab, state, basis, context }: { vocab: Vocab<K>; state: unknown; basis: unknown; context?: string }) {
  const g = guardGenuineState(state, basis);
  if (g.refusedClaim) {
    return (
      <span className="inline-flex flex-wrap items-center gap-1" data-refused-claim={g.refusedClaim} title={g.reason ?? undefined}>
        <TonePill tone="uncertain" label={`Unverified claim of ${g.refusedClaim.toLowerCase().replace(/_/g, ' ')}`} context={context} testValue="REFUSED_CLAIM" />
      </span>
    );
  }
  return <TokenBadge vocab={vocab} value={state} context={context} />;
}

export function RefusedClaimNote({ state, basis }: { state: unknown; basis: unknown }) {
  const g = guardGenuineState(state, basis);
  if (!g.refusedClaim) return null;
  return (
    <p role="note" className="mt-1 rounded border border-st-uncertain/40 bg-st-uncertain/10 px-2 py-1 text-xs text-ink-2" data-testid="refused-claim-note">
      <ShieldQuestion aria-hidden="true" size={13} className="mr-1 inline" />
      {g.reason}
    </p>
  );
}

/** Deterministic failure precedence banner for AI/CTI/SOC views (A03-26). */
export function DeterministicPrecedence({ inputs, subject }: { inputs: readonly DeterministicInput[]; subject: string }) {
  const r = applyDeterministicPrecedence(inputs);
  const tone = r.gate === 'FAILED' ? 'border-st-invalid/50 bg-st-invalid/10' : 'border-line bg-surface-2';
  return (
    <div role={r.gate === 'FAILED' ? 'alert' : 'note'} className={cn('flex flex-col gap-1 rounded-md border px-3 py-2 text-xs', tone)} data-testid="deterministic-precedence" data-gate={r.gate} data-suppressed={r.suppressed ? 'true' : 'false'}>
      <span className="flex flex-wrap items-center gap-2">
        <ShieldAlert aria-hidden="true" size={14} />
        <span className="font-semibold text-ink-1">Deterministic checks for {subject}</span>
        <TokenBadge vocab={PROOF_GATE} value={r.gate} context="Proof gate" />
      </span>
      <span className="text-ink-2">{r.message}</span>
      <span className="flex flex-wrap gap-2">
        {inputs.map((i) => {
          const m = /^([A-Z0-9-]+)@(\d+)$/.exec(i.ref);
          return (
            <span key={i.ref} className="mono text-[11px] text-ink-3">
              {m && m[1]!.startsWith('EV-') ? <a className="text-accent hover:underline" href={href('evidence-vault', m[1], { v: m[2]! })}>{i.ref}</a> : i.ref}: {typeof i.outcome === 'string' ? i.outcome : 'unknown'}
            </span>
          );
        })}
      </span>
    </div>
  );
}

const DIM_STATE_TONE: Record<string, 'verified' | 'invalid' | 'uncertain' | 'pending' | 'neutral' | 'missing'> = {
  PASSED_DECLARED_SCOPE: 'verified', FAILED: 'invalid', UNRESOLVED: 'uncertain', NOT_ASSESSED: 'pending', ASSESSED: 'neutral', HIGH: 'missing', MEDIUM: 'uncertain', LOW: 'neutral',
};

/** Engine I trust vector T(e,p) = (I, A, C, R, Q, U). No scalar, no aggregate, no colour-only encoding. */
export function TrustVectorPanel({ trust }: { trust: TrustVectorVM | null }) {
  if (!trust) return <p className="text-xs text-ink-3" data-testid="trust-vector-absent">No trust vector is supplied for this record. Nothing is inferred.</p>;
  return (
    <div className="flex flex-col gap-2" data-testid="trust-vector">
      <p className="text-xs text-ink-2">
        Trust vector for <span className="mono">{trust.subject}</span> · {trust.policy}. Each dimension stands alone: there is no combined trust score, and the proof gate is noncompensatory.
      </p>
      <ul className="grid grid-cols-1 gap-1.5 sm:grid-cols-2 lg:grid-cols-3">
        {trust.dims.map((d) => {
          const state = typeof d.state === 'string' ? d.state : '';
          const tone = DIM_STATE_TONE[state];
          return (
            <li key={d.dim} className="flex flex-col gap-1 rounded-md border border-line px-2.5 py-1.5 text-xs" data-trust-dim={d.dim} data-trust-state={tone ? state : 'UNRECOGNISED'}>
              <span className="flex flex-wrap items-center justify-between gap-1">
                <span className="font-semibold text-ink-1">{d.dim} · {TRUST_DIMENSION_LABEL[d.dim].label}</span>
                {tone ? <TonePill tone={tone} label={state.replace(/_/g, ' ').toLowerCase()} testValue={state} context={TRUST_DIMENSION_LABEL[d.dim].label} /> : <TonePill tone="uncertain" label="Unrecognised value" testValue="UNRECOGNISED" />}
              </span>
              <span className="text-ink-3">{TRUST_DIMENSION_LABEL[d.dim].scope}</span>
              <span className="text-ink-2">{d.basis}</span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

/** Operational risk, kept visually and semantically separate from trust. */
export function RiskPanel({ risk }: { risk: { level: unknown; basis: string; uncertainty: string } }) {
  return (
    <div className="flex flex-col gap-1 rounded-md border border-line px-3 py-2 text-xs" data-testid="risk-panel">
      <span className="flex flex-wrap items-center gap-2"><span className="font-semibold text-ink-1">Operational risk (separate from trust)</span><RiskBadge risk={risk.level} /></span>
      <span className="text-ink-2">{risk.basis}</span>
      <span className="text-ink-3">Uncertainty: {risk.uncertainty}</span>
    </div>
  );
}

/** Quality/factor vector with missing and conflict flags (CTI_RESEARCH). */
export function FactorList({ items, labels }: { items: readonly { factor: string; state: unknown; detail: string }[]; labels: Record<string, { label: string; measure: string }> }) {
  if (items.length === 0) return <p className="text-xs text-ink-3">Quality factors were not loaded in this projection. Nothing is inferred.</p>;
  return (
    <ul className="flex flex-col gap-1" data-testid="quality-vector">
      {items.map((f) => (
        <li key={f.factor} className="flex flex-col gap-0.5 rounded-md border border-line px-2.5 py-1.5 text-xs sm:flex-row sm:items-start sm:gap-3" data-factor={f.factor}>
          <span className="min-w-[12rem] font-semibold text-ink-1">{labels[f.factor]?.label ?? f.factor}</span>
          <TokenBadge vocab={FACTOR_STATE} value={f.state} context={labels[f.factor]?.label ?? f.factor} />
          <span className="text-ink-2">{f.detail}</span>
        </li>
      ))}
    </ul>
  );
}

/**
 * Indicator value as inert text. Defanged by default; the exact value can be revealed as plain text.
 * Never a link, never resolved, fetched or executed.
 */
export function InertIndicator({ value, label = 'indicator' }: { value: string; label?: string }) {
  const [exact, setExact] = useState(false);
  const shown = exact ? value.slice(0, 512) : defang(value);
  return (
    <span className="inline-flex max-w-full flex-wrap items-center gap-1.5" data-inert-indicator>
      <code className="mono max-w-full break-all rounded bg-surface-2 px-1 py-px text-[11.5px] text-ink-1" data-display={exact ? 'exact' : 'defanged'}>{shown}</code>
      <button type="button" className="text-[11px] text-accent hover:underline" aria-pressed={exact} onClick={() => setExact((v) => !v)}>
        {exact ? 'Show defanged' : 'Show exact'}<span className="sr-only"> {label} text</span>
      </button>
    </span>
  );
}

/** Link-styled view switcher. Each view has its own URL so it is independently navigable. */
export function ViewNav({ label, items, active }: { label: string; items: readonly { id: string; label: ReactNode; to: string; hidden?: boolean; note?: string }[]; active: string }) {
  return (
    <nav aria-label={label} className="flex flex-wrap gap-1 border-b border-line" data-testid="view-nav">
      {items.filter((i) => !i.hidden).map((i) => (
        <a
          key={i.id}
          href={i.to}
          aria-current={i.id === active ? 'page' : undefined}
          data-view={i.id}
          className={cn('-mb-px rounded-t-md border-b-2 px-3 py-1.5 text-sm', i.id === active ? 'border-accent font-semibold text-ink-1' : 'border-transparent text-ink-3 hover:text-ink-1')}
        >
          {i.label}
        </a>
      ))}
    </nav>
  );
}

/** Mock/synthetic boundary statement for a section (A03-25). */
export function SyntheticBoundary({ children }: { children: ReactNode }) {
  return (
    <p className="rounded-md border border-dashed border-synthetic/60 px-3 py-1.5 text-[11.5px] text-ink-2" data-testid="synthetic-boundary">
      <span className="font-semibold text-ink-1">Synthetic fixture view (A03-FIX-v1). </span>
      {children}
    </p>
  );
}

/** Render source text with character-offset highlights as React text only. Overlapping spans are listed, not nested. */
export function SpanHighlighter({ text, spans, selected, onSelect }: { text: string; spans: readonly { id: string; start: number; end: number; label: string }[]; selected: string | null; onSelect: (id: string) => void }) {
  const sorted = [...spans].filter((s) => s.start >= 0 && s.end <= text.length && s.start < s.end).sort((a, b) => a.start - b.start);
  const parts: ReactNode[] = [];
  let cursor = 0;
  for (const s of sorted) {
    if (s.start < cursor) continue; // overlap: listed in the table, not nested here
    if (s.start > cursor) parts.push(text.slice(cursor, s.start));
    parts.push(
      <mark key={s.id} data-span={s.id} className={cn('rounded px-0.5 text-ink-1', selected === s.id ? 'bg-accent/40 outline outline-1 outline-accent' : 'bg-accent/15')}>
        <button type="button" className="max-w-full break-all text-left" onClick={() => onSelect(s.id)}>
          {text.slice(s.start, s.end)}
          <span className="sr-only"> ({s.label}, span {s.start}–{s.end})</span>
        </button>
      </mark>,
    );
    cursor = s.end;
  }
  if (cursor < text.length) parts.push(text.slice(cursor));
  return <p className="whitespace-pre-wrap break-words [overflow-wrap:anywhere] rounded-md border border-line bg-surface-2 p-3 text-sm leading-6 text-ink-2" data-testid="span-text">{parts}</p>;
}
