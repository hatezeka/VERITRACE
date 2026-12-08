/**
 * Shared A02 forensic presentation components. Every status token is parsed against a canonical
 * vocabulary; unrecognised input renders as an explicit "Unrecognised value" state and never as
 * success. Untrusted strings are rendered as React text only (no HTML injection paths).
 */
import { useState, type ComponentType, type ReactNode } from 'react';
import { CheckCircle2, XOctagon, FileQuestion, CloudOff, HelpCircle, Clock3, MinusCircle, Info, Copy, Hash, ShieldOff } from 'lucide-react';
import { cn } from '../ui/cn';
import { TONE_CLASS } from '../ui/StatusBadge';
import type { Tone } from '../../domain/status';
import {
  CHECK_BASIS, CHECK_OUTCOME, DIGEST_KINDS, DIMENSIONS, DIMENSION_LABEL, DISPOSITION_META, GAP_STATE, composeDisposition, parseToken,
  type Disposition, type EvidenceCheck, type Vocab,
} from '../../domain/forensics';
import type { DigestVM, GapVM } from '../../domain/forensicViewModels';
import { DataTable } from '../ui/DataTable';

type IconType = ComponentType<{ size?: number; 'aria-hidden'?: boolean | 'true'; className?: string }>;
export const TONE_ICON: Record<Tone, IconType> = {
  verified: CheckCircle2, invalid: XOctagon, missing: FileQuestion, unavailable: CloudOff, uncertain: HelpCircle, pending: Clock3, neutral: MinusCircle, info: Info,
};

export function TonePill({ tone, label, context, testValue, className, square }: { tone: Tone; label: string; context?: string; testValue: string; className?: string; square?: boolean }) {
  const Icon = TONE_ICON[tone];
  return (
    <span data-token={testValue} className={cn('inline-flex max-w-full items-center gap-1 border px-2 py-0.5 text-left text-xs font-semibold whitespace-normal sm:whitespace-nowrap', square ? 'rounded-sm' : 'rounded-full', TONE_CLASS[tone], className)}>
      <Icon aria-hidden="true" size={13} className="shrink-0" />
      {context && <span className="sr-only">{context}: </span>}
      <span>{label}</span>
    </span>
  );
}

/** Badge for any canonical vocabulary token (state machine, outcome, support status…). */
export function TokenBadge<K extends string>({ vocab, value, context, className }: { vocab: Vocab<K>; value: unknown; context?: string; className?: string }) {
  const p = parseToken(vocab, value);
  if (!p.value) return <TonePill tone="uncertain" label="Unrecognised value" context={context} testValue="UNRECOGNISED" className={className} />;
  const m = vocab.meta[p.value];
  return (
    <span title={m.description} className="inline-flex max-w-full">
      <TonePill tone={m.tone} label={m.label} context={context} testValue={p.value} className={className} />
    </span>
  );
}

/** Outcome for one check; null outcome = not run. */
export function OutcomeBadge({ outcome, context }: { outcome: unknown; context?: string }) {
  if (outcome === null || outcome === undefined) return <TonePill tone="pending" label="Not run" context={context} testValue="NOT_RUN" />;
  return <TokenBadge vocab={CHECK_OUTCOME} value={outcome} context={context} />;
}

export function BasisChip({ basis }: { basis: unknown }) {
  const p = parseToken(CHECK_BASIS, basis);
  const label = p.value ? CHECK_BASIS.meta[p.value].label : 'Unknown basis';
  return (
    <span data-basis={p.value ?? 'UNKNOWN'} title={p.value ? CHECK_BASIS.meta[p.value].description : undefined} className="inline-flex items-center rounded border border-dashed border-line px-1.5 py-px text-[10.5px] text-ink-3">
      <span className="sr-only">Basis: </span>
      {label}
    </span>
  );
}

export function DispositionBadge({ disposition, context }: { disposition: Disposition; context?: string }) {
  const m = DISPOSITION_META[disposition];
  return (
    <span title={m.description} className="inline-flex max-w-full">
      <TonePill tone={m.tone} label={m.label} context={context} testValue={disposition} />
    </span>
  );
}

const SEVERITY_TONE = { CRITICAL: 'invalid', HIGH: 'missing', MEDIUM: 'pending', LOW: 'neutral' } as const;
/** Incident severity: an operational triage axis, deliberately square and separate from trust and from risk. */
export function SeverityBadge({ severity }: { severity: unknown }) {
  const s = typeof severity === 'string' && severity in SEVERITY_TONE ? (severity as keyof typeof SEVERITY_TONE) : null;
  return (
    <span data-severity={s ?? 'UNRECOGNISED'} className={cn('inline-flex items-center gap-1 whitespace-nowrap rounded-sm border px-1.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide', TONE_CLASS[s ? SEVERITY_TONE[s] : 'uncertain'])}>
      <span className="sr-only">Severity: </span>
      {s ? `${s.toLowerCase()} severity` : 'severity unrecognised'}
    </span>
  );
}

/** A digest with its authority; placeholders and absent values are labelled, never presented as real. */
export function DigestField({ digest, recompute }: { digest: DigestVM; recompute?: ReactNode }) {
  const meta = DIGEST_KINDS[digest.kind];
  const [copied, setCopied] = useState(false);
  const value = digest.value;
  const placeholder = value?.startsWith('syn-');
  return (
    <div className="flex min-w-0 flex-col gap-1 rounded-md border border-line px-3 py-2" data-digest={digest.kind}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="flex items-center gap-1.5 text-xs font-semibold text-ink-1"><Hash aria-hidden="true" size={12} />{meta.label}</span>
        {value && !placeholder && (
          <button
            type="button"
            className="inline-flex items-center gap-1 rounded px-1 text-[11px] text-ink-3 hover:text-ink-1"
            onClick={() => {
              void navigator.clipboard?.writeText(value).then(() => setCopied(true), () => setCopied(false));
            }}
            aria-label={`Copy ${meta.label}`}
          >
            <Copy aria-hidden="true" size={11} /> {copied ? 'Copied' : 'Copy'}
          </button>
        )}
      </div>
      {value === null ? (
        <span className="text-xs text-st-missing">Not recorded in this projection</span>
      ) : (
        <span className="mono break-all text-[11.5px] text-ink-2" data-placeholder={placeholder ? 'true' : 'false'}>
          {value}
          {placeholder && <span className="ml-1 font-sans text-[10.5px] text-synthetic">(synthetic placeholder — not a digest)</span>}
        </span>
      )}
      <span className="text-[11px] text-ink-3">{meta.authority}</span>
      {digest.note && <span className="text-[11px] text-ink-3">{digest.note}</span>}
      {recompute}
    </div>
  );
}

/** Checks grouped by dimension; each dimension composes its own disposition (never one overall "verified"). */
export function CheckDimensions({ checks, browserRecompute }: { checks: readonly EvidenceCheck[]; browserRecompute?: Record<string, ReactNode> }) {
  return (
    <div className="flex flex-col gap-3" data-testid="check-dimensions">
      {DIMENSIONS.map((d) => {
        const list = checks.filter((c) => c.dimension === d);
        if (!list.length) return null;
        const disp = composeDisposition(list);
        return (
          <section key={d} aria-label={DIMENSION_LABEL[d].label} className="rounded-md border border-line" data-dimension={d} data-disposition={disp.disposition}>
            <header className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-surface-2 px-3 py-1.5">
              <span className="flex flex-col">
                <span className="text-xs font-semibold text-ink-1">{DIMENSION_LABEL[d].label}</span>
                <span className="text-[11px] text-ink-3">{DIMENSION_LABEL[d].scope}</span>
              </span>
              <DispositionBadge disposition={disp.disposition} context={DIMENSION_LABEL[d].label} />
            </header>
            <ul className="divide-y divide-line">
              {list.map((c) => (
                <li key={c.id} className="flex flex-wrap items-start justify-between gap-2 px-3 py-1.5 text-xs" data-check={c.id}>
                  <span className="flex min-w-0 flex-col">
                    <span className="text-ink-1">{c.label}{!c.required && <span className="ml-1 text-ink-3">(optional)</span>}</span>
                    {c.reason && <span className="text-ink-3">{c.reason}</span>}
                    {browserRecompute?.[c.id]}
                  </span>
                  <span className="flex shrink-0 items-center gap-1.5">
                    <OutcomeBadge outcome={c.outcome} context={c.label} />
                    <BasisChip basis={c.basis} />
                  </span>
                </li>
              ))}
            </ul>
          </section>
        );
      })}
    </div>
  );
}

export function ClaimSeparationNote() {
  return (
    <p className="flex items-start gap-1.5 text-[11.5px] text-ink-3" data-testid="claim-separation">
      <ShieldOff aria-hidden="true" size={13} className="mt-px shrink-0" />
      <span>
        Integrity (byte consistency), authenticity (attributable signed statement) and factual correctness are separate claims. No check here establishes that
        the content is true. Outcomes marked “Fixture-declared” are synthetic values, not verification results; no Compellio Registry or Anvil result is shown.
      </span>
    </p>
  );
}

/** SM-06 gaps. A gap is an observability statement; it never proves deletion or tampering. */
export function GapList({ gaps, caption = 'Missing-evidence observations (SM-06)' }: { gaps: readonly GapVM[]; caption?: string }) {
  if (!gaps.length) return <p className="text-xs text-ink-3">No missing-evidence observation is recorded in this scope. This is not proof of completeness.</p>;
  return (
    <div className="flex flex-col gap-2" data-testid="gap-list">
      <p className="text-[11.5px] text-ink-3">
        A gap means expected sequence indices were not observed. It does not prove deletion, tampering or attacker activity. No collector heartbeat measurements are shown: none exist in the synthetic fixtures.
      </p>
      <DataTable
        caption={caption}
        dense
        rows={gaps}
        rowKey={(g) => g.id}
        columns={[
          { key: 'id', header: 'Gap', rowHeader: true, render: (g) => <span className="mono text-ink-1">{g.id}</span> },
          { key: 'scope', header: 'Scope', render: (g) => <span className="mono text-[11px] text-ink-2">{g.scope.source} · {g.scope.stream} · {g.scope.epoch}</span> },
          { key: 'int', header: 'Unobserved sequence', render: (g) => <span className="mono text-ink-2">{g.interval.fromSeq}–{g.interval.toSeq}</span> },
          { key: 'state', header: 'State', render: (g) => <TokenBadge vocab={GAP_STATE} value={g.state} context="Gap state" /> },
          { key: 'basis', header: 'Basis', render: (g) => <span className="text-ink-2">{g.basis}</span> },
          {
            key: 'hist', header: 'History', render: (g) => (
              <ol className="flex flex-col gap-0.5 text-[11px] text-ink-3">
                {g.history.map((h, i) => (
                  <li key={i}>{h.at}: {h.from ?? '∅'} → {h.to} — {h.reason}</li>
                ))}
              </ol>
            ),
          },
          { key: 'lim', header: 'Limitations', render: (g) => <span className="text-[11px] text-ink-3">{g.limitations.join(' ') || '—'}</span> },
        ]}
      />
    </div>
  );
}

export function KeyValue({ label, children }: { label: ReactNode; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-ink-3">{label}</dt>
      <dd className="min-w-0 break-words text-ink-1">{children}</dd>
    </div>
  );
}

/** Explicit resource bound statement (§17). */
export function BoundNote({ children }: { children: ReactNode }) {
  return <p className="text-[11px] text-ink-3" data-testid="bound-note">{children}</p>;
}
