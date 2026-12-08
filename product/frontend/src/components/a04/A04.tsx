/**
 * Shared A04 presentation components (DASH-10/11/12/16). Untrusted strings render as React text only;
 * nothing here uses innerHTML, resolves URLs from data, or fetches anything. Status is never encoded by
 * colour alone: every badge carries an icon and a text label.
 */
import { useEffect, useState, type ReactNode } from 'react';
import { Download, FileJson, Printer, Table } from 'lucide-react';
import { TokenBadge, TonePill } from '../forensic/Forensic';
import { Button } from '../ui/Button';
import { DataTable } from '../ui/DataTable';
import { Dialog } from '../ui/Dialog';
import { cn } from '../ui/cn';
import { CHECK_OUTCOME, parseToken } from '../../domain/forensics';
import { A04_BASIS, DISPOSITION, RUN_STATE } from '../../domain/a04';
import { DIMENSIONS, dimensionOutcome, type VerificationReport } from '../../domain/a04/verifier';
import { INTEGRITY_SCOPE_NOTE, type Check } from '../../domain/a04/outcomes';
import { buildReport, downloadText, REPORT_DISCLAIMER, ReportTooLarge, toCsv } from '../../domain/a04/exports';
import { useApp } from '../../app/AppContext';

export function A04BasisChip({ basis }: { basis: unknown }) {
  const p = parseToken(A04_BASIS, basis);
  return (
    <span data-a04-basis={p.value ?? 'UNKNOWN'} title={p.value ? A04_BASIS.meta[p.value].description : undefined} className="inline-flex items-center rounded border border-dashed border-line px-1.5 py-px text-[10.5px] text-ink-3">
      <span className="sr-only">Basis: </span>
      {p.value ? A04_BASIS.meta[p.value].label : 'Unknown basis'}
    </span>
  );
}

export function A04Boundary({ children }: { children: ReactNode }) {
  return (
    <p className="rounded-md border border-dashed border-synthetic/60 px-3 py-1.5 text-[11.5px] text-ink-2" data-testid="synthetic-boundary">
      <span className="font-semibold text-ink-1">Synthetic fixture view (A04-FIX-v1). </span>
      {children}
    </p>
  );
}

export function DispositionBanner({ report }: { report: VerificationReport }) {
  const d = parseToken(DISPOSITION, report.disposition).value;
  const failed = d === 'FAILED_INVALID' || d === 'FAILED_UNTRUSTED' || d === 'FAILED_INPUT';
  return (
    <div role={failed ? 'alert' : 'status'} className={cn('flex flex-col gap-1 rounded-md border px-3 py-2 text-xs', failed ? 'border-st-invalid/50 bg-st-invalid/10' : 'border-line bg-surface-2')} data-testid="disposition" data-disposition={d ?? 'UNRECOGNISED'}>
      <span className="flex flex-wrap items-center gap-2">
        <span className="font-semibold text-ink-1">Overall outcome</span>
        <TokenBadge vocab={DISPOSITION} value={report.disposition} context="Overall outcome" />
        <span className="text-ink-3">Run state:</span>
        <TokenBadge vocab={RUN_STATE} value={report.runState} context="Run state" />
      </span>
      <span className="text-ink-2">{d ? DISPOSITION.meta[d].description : 'Unrecognised disposition. Nothing is inferred.'} The overall outcome is a precedence rule over the required checks (INVALID › UNTRUSTED › unresolved › verified), not a score.</span>
      <span className="text-ink-3">{report.scope}</span>
    </div>
  );
}

/** Ten verification dimensions shown independently. No aggregate score. */
export function DimensionGrid({ checks, highlight }: { checks: readonly Check[]; highlight?: ReadonlySet<string> }) {
  return (
    <ul className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-3" data-testid="dimensions">
      {DIMENSIONS.map((d) => {
        const o = dimensionOutcome(checks, d.checks);
        const hl = highlight?.has(d.id);
        return (
          <li key={d.id} className={cn('flex flex-col gap-1 rounded-md border px-3 py-2 text-xs', hl ? 'border-st-invalid/70 ring-1 ring-st-invalid/40' : 'border-line')} data-dimension={d.id} data-dimension-outcome={o} data-affected={hl ? 'true' : 'false'}>
            <span className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-ink-1">{d.label}{hl && <span className="ml-1 text-st-invalid">(affected)</span>}</span>
              <TokenBadge vocab={CHECK_OUTCOME} value={o} context={d.label} />
            </span>
            <span className="text-ink-3">{d.note}</span>
            <span className="mono text-[10.5px] text-ink-3">{d.checks.map((c) => `${c}: ${checks.find((x) => x.check === c)?.outcome ?? '—'}`).join(' · ')}</span>
          </li>
        );
      })}
    </ul>
  );
}

const fmtObserved = (o: Check['observed']) => Object.entries(o).filter(([, v]) => v !== null && v !== '').map(([k, v]) => `${k}=${String(v)}`).join(' · ');

export function CheckTable({ checks, caption = 'Per-check results' }: { checks: readonly Check[]; caption?: string }) {
  return (
    <DataTable caption={caption} captionVisible dense rows={checks} rowKey={(c) => c.check} columns={[
      { key: 'c', header: 'Check', rowHeader: true, render: (c) => <span className="mono text-[11.5px]" data-check={c.check} data-check-outcome={c.outcome}>{c.check}</span> },
      { key: 'o', header: 'Outcome', render: (c) => <TokenBadge vocab={CHECK_OUTCOME} value={c.outcome} context={c.check} /> },
      { key: 'r', header: 'Reason', render: (c) => <span className="mono text-[11px] text-ink-2">{c.reason}</span> },
      { key: 'b', header: 'Basis', render: (c) => <A04BasisChip basis={c.basis} /> },
      { key: 'd', header: 'Detail', render: (c) => <span className="text-ink-2">{c.detail || '—'}{Object.keys(c.observed).length > 0 && <span className="mono mt-0.5 block break-all text-[10.5px] text-ink-3">{fmtObserved(c.observed)}</span>}</span> },
    ]} />
  );
}

export function verificationCsv(r: VerificationReport): string {
  return toCsv(
    [{ key: 'check', label: 'check' }, { key: 'outcome', label: 'outcome' }, { key: 'reason', label: 'reason' }, { key: 'basis', label: 'basis' }, { key: 'detail', label: 'detail' }],
    r.checks.map((c) => ({ ...c })),
    [REPORT_DISCLAIMER, `package ${r.packageId ?? 'unreadable'} · policy ${r.policy.policyId} · trust ${r.trustConfig} · disposition ${r.disposition}`],
  );
}

/** Deterministic JSON content for a verification run (timings and runtime metadata excluded from the digest). */
export function verificationReportContent(r: VerificationReport) {
  const { timings: _t, ...rest } = r;
  void _t;
  return { kind: 'A04 local verification report (prototype)', integrityScope: INTEGRITY_SCOPE_NOTE, ...rest };
}

/** Local export controls: JSON (canonical content + digest), CSV (injection-safe), print view. */
export function ExportControls({ name, content, csv, printTitle, printBody }: { name: string; content: () => unknown; csv?: () => string; printTitle: string; printBody: () => ReactNode }) {
  const { notify } = useApp();
  const [printing, setPrinting] = useState(false);
  const [busy, setBusy] = useState(false);
  const fail = (e: unknown) => notify({ tone: 'warning', title: 'Export refused', body: e instanceof ReportTooLarge ? e.message : 'The export could not be generated.' });
  return (
    <div className="flex flex-wrap items-center gap-2" data-testid="export-controls">
      <Button size="sm" icon={<FileJson aria-hidden="true" size={14} />} disabledReason={busy ? 'Generating…' : undefined} onClick={async () => {
        setBusy(true);
        try {
          const { text, envelope } = await buildReport(content());
          downloadText(`${name}.json`, 'application/json', text);
          notify({ tone: 'success', title: 'JSON report generated locally', body: `content SHA-256 ${envelope.contentSha256.slice(0, 16)}… (runtime metadata excluded). Not signed or certified.` });
        } catch (e) {
          fail(e);
        } finally {
          setBusy(false);
        }
      }}>Download JSON</Button>
      {csv && <Button size="sm" icon={<Table aria-hidden="true" size={14} />} onClick={() => {
        try {
          downloadText(`${name}.csv`, 'text/csv', csv());
          notify({ tone: 'success', title: 'CSV generated locally', body: 'Formula-leading cells are neutralised with an apostrophe.' });
        } catch (e) {
          fail(e);
        }
      }}>Download CSV</Button>}
      <Button size="sm" icon={<Printer aria-hidden="true" size={14} />} onClick={() => setPrinting(true)}>Print view</Button>
      <span className="inline-flex items-center gap-1 text-[11px] text-ink-3"><Download aria-hidden="true" size={12} />Generated in this browser only · not signed, certified or submitted</span>
      {printing && <PrintView title={printTitle} onClose={() => setPrinting(false)}>{printBody()}</PrintView>}
    </div>
  );
}

/** Print-friendly view in a dialog. `window.print()` prints only the dialog content (see styles.css @media print). */
export function PrintView({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  useEffect(() => {
    document.body.classList.add('a04-printing');
    return () => document.body.classList.remove('a04-printing');
  }, []);
  return (
    <Dialog open onClose={onClose} title={`Print view: ${title}`} footer={<><Button onClick={() => window.print()} icon={<Printer aria-hidden="true" size={14} />}>Print</Button><Button variant="ghost" onClick={onClose}>Close</Button></>}>
      <article className="a04-print-root flex flex-col gap-2 text-xs text-ink-1" data-testid="print-view">
        <p className="rounded border border-dashed border-line px-2 py-1 text-ink-2">{REPORT_DISCLAIMER}</p>
        {children}
      </article>
    </Dialog>
  );
}

export function OutcomePill({ outcome, context }: { outcome: unknown; context?: string }) {
  if (outcome === null || outcome === undefined) return <TonePill tone="pending" label="No outcome claimed" context={context} testValue="NONE" />;
  const asCheck = parseToken(CHECK_OUTCOME, outcome);
  if (asCheck.value) return <TokenBadge vocab={CHECK_OUTCOME} value={outcome} context={context} />;
  return <TokenBadge vocab={DISPOSITION} value={outcome} context={context} />;
}
