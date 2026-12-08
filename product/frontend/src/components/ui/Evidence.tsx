import { useState } from 'react';
import { Check, Copy, FileDigit, Gauge, Sigma } from 'lucide-react';
import { StatusBadge, SyntheticBadge } from './StatusBadge';
import { cn } from './cn';
import { OUTCOME_META, parseConfidence, summarizeChecks } from '../../domain/status';
import type { CheckVM, EvidenceRefVM, UncertaintyVM } from '../../domain/viewModels';

function shortDigest(d: string) {
  return d.length > 20 ? `${d.slice(0, 10)}…${d.slice(-6)}` : d;
}

/** Evidence reference: id, version, digest and integrity outcome; all text-rendered. */
export function EvidenceRef({ ev, synthetic = true }: { ev: EvidenceRefVM; synthetic?: boolean }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-md border border-line bg-surface-2 px-2.5 py-1.5 text-xs" data-evidence-id={ev.id}>
      <FileDigit aria-hidden="true" size={14} className="text-ink-3" />
      <span className="mono text-ink-1">{ev.id}</span>
      <span className="text-ink-3">v{ev.version}</span>
      <span className="text-ink-3">{ev.kind}</span>
      {ev.digest ? (
        <span className="inline-flex items-center gap-1 text-ink-2">
          <span className="sr-only">Digest </span>
          <span className="mono" title={ev.digest}>
            {shortDigest(ev.digest)}
          </span>
          <button
            type="button"
            aria-label={`Copy digest of ${ev.id}`}
            className="rounded p-0.5 text-ink-3 hover:text-ink-1"
            onClick={() => {
              void navigator.clipboard?.writeText(ev.digest ?? '').catch(() => undefined);
              setCopied(true);
              window.setTimeout(() => setCopied(false), 1200);
            }}
          >
            {copied ? <Check aria-hidden="true" size={12} /> : <Copy aria-hidden="true" size={12} />}
          </button>
        </span>
      ) : (
        <span className="text-ink-3">No digest recorded</span>
      )}
      <StatusBadge status={ev.integrity} context="Integrity" />
      {synthetic && <SyntheticBadge />}
    </div>
  );
}

/**
 * Per-check verification result with a noncompensating summary. The summary is derived from
 * the checks by `summarizeChecks` and can never be VERIFIED if any required check is not.
 */
export function VerificationResult({ checks, title = 'Verification checks', modelConfidence, modelLabel }: { checks: readonly CheckVM[]; title?: string; modelConfidence?: unknown; modelLabel?: string | null }) {
  const summary = summarizeChecks(checks);
  const conf = parseConfidence(modelConfidence);
  return (
    <div className="flex flex-col gap-2" data-summary={summary.outcome}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-xs font-semibold text-ink-2">{title}:</span>
        <StatusBadge status={summary.outcome} context="Summary" />
        <span className="text-xs text-ink-3">{summary.reason}</span>
      </div>
      <ul className="flex flex-col divide-y divide-line rounded-md border border-line">
        {checks.map((c) => (
          <li key={c.id} className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5 text-xs">
            <span className="flex min-w-0 items-center gap-1.5">
              <Sigma aria-hidden="true" size={12} className="text-ink-3" />
              <span className="text-ink-1">{c.label}</span>
              <span className="text-ink-3">
                · {c.kind === 'DETERMINISTIC' ? 'deterministic' : c.kind === 'EXTERNAL' ? 'external dependency' : 'model-assisted'}
                {c.required ? '' : ' · optional'}
              </span>
            </span>
            <span className="flex items-center gap-2">
              {c.detail && <span className="text-ink-3">{c.detail}</span>}
              <StatusBadge status={c.status} context={c.label} />
            </span>
          </li>
        ))}
      </ul>
      {modelConfidence !== undefined && (
        <p className="flex flex-wrap items-center gap-1.5 text-xs text-ink-3" data-testid="model-confidence">
          <Gauge aria-hidden="true" size={13} />
          {conf === null ? (
            <span>Model confidence: not available or malformed (ignored)</span>
          ) : (
            <span>
              {modelLabel ?? 'Model'} confidence {Math.round(conf * 100)}% — informational only; it does not change the{' '}
              {OUTCOME_META[summary.outcome].label.toLowerCase()} verification summary.
            </span>
          )}
        </p>
      )}
    </div>
  );
}

const UNC_STYLE = {
  LOW: { label: 'Low uncertainty', bars: 1, cls: 'text-st-verified' },
  MODERATE: { label: 'Moderate uncertainty', bars: 2, cls: 'text-st-missing' },
  HIGH: { label: 'High uncertainty', bars: 3, cls: 'text-st-uncertain' },
} as const;

/** Qualitative uncertainty with its basis. `null` level renders "Not assessed", never "low". */
export function UncertaintyIndicator({ value }: { value: UncertaintyVM }) {
  const s = value.level ? UNC_STYLE[value.level] : null;
  return (
    <span className="inline-flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-xs" data-uncertainty={value.level ?? 'NOT_ASSESSED'}>
      <span aria-hidden="true" className={cn('inline-flex items-end gap-px', s?.cls ?? 'text-ink-3')}>
        {[1, 2, 3].map((b) => (
          <span key={b} className={cn('w-1 rounded-sm', b <= (s?.bars ?? 0) ? 'bg-current' : 'bg-line-strong')} style={{ height: 4 + b * 3 }} />
        ))}
      </span>
      <span className="whitespace-nowrap text-ink-1">{s ? s.label : 'Uncertainty not assessed'}</span>
      <span className="basis-full text-ink-3">{value.basis}</span>
    </span>
  );
}
