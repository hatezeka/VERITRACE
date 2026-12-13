import { inventoryFor } from '../domain/inventory';
import { CLASS_LABEL, intentHeadline, registryStatusHeadline, type AssuranceClass } from '../domain/assurance';
import { EVIDENCE_STATE, PACKAGE_STATE } from '../domain/vocabulary';
import { countBy } from '../domain/lists';
import { LiveView, NoAccess, SectionHeader, UpstreamNotice, useLive, useStore } from '../ui/core';
import { Card } from '../../components/ui/Card';
import { href } from '../../app/router';

/**
 * DASH-01 (partial). Only counts of data the caller may read. No trust score, risk level, incident or alert
 * summary is shown, because the product exposes none; their absence is stated, not filled.
 */
export function CommandLive() {
  const store = useStore();
  return (
    <div className="flex flex-col gap-4">
      <SectionHeader inv={inventoryFor('DASH-01')} />
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        {store.can('evidence.read') ? <EvidenceSummary /> : <Card title="Evidence"><NoAccess operation="evidence.read" /></Card>}
        {store.can('registry.read') ? <RegistrySummary /> : <Card title="Registry commitments"><NoAccess operation="registry.read" /></Card>}
        {store.can('package.read') ? <PackageSummaryCard /> : <Card title="Packages"><NoAccess operation="package.read" /></Card>}
      </div>
      <Card title="Not available in this product version">
        <ul className="list-disc pl-5 text-[13px] text-ink-2" data-testid="command-missing">
          <li>Trust outcomes: not available in this version. No aggregate or per-dimension trust value is shown.</li>
          <li>Operational risk: not available in this version. Risk is not inferred from verification results.</li>
          <li>Incident, alert and threat summaries: not available on this page in this version.</li>
        </ul>
      </Card>
    </div>
  );
}

function CountList({ rows, label, link }: { rows: Array<{ key: string; label: string; n: number; cls?: string }>; label: string; link?: string }) {
  return (
    <table className="w-full text-[13px]">
      <caption className="sr-only">{label}</caption>
      <thead className="sr-only"><tr><th scope="col">Category</th><th scope="col">Count</th></tr></thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.key} className="border-t border-line first:border-t-0" data-class={r.cls}>
            <th scope="row" className="py-1.5 pr-2 text-left font-normal text-ink-2">{r.label}</th>
            <td className="py-1.5 text-right font-semibold tabular-nums text-ink-1">{r.n}</td>
          </tr>
        ))}
        {rows.length === 0 && <tr><td className="py-1.5 text-ink-3" colSpan={2}>None in your tenant.</td></tr>}
      </tbody>
      {link && <tfoot><tr><td colSpan={2} className="pt-2"><a className="text-[12px] text-accent hover:underline" href={link}>Open section</a></td></tr></tfoot>}
    </table>
  );
}

function EvidenceSummary() {
  const store = useStore();
  const load = useLive('evidence:list', (signal) => store.endpoints.listEvidence({ signal }));
  return (
    <Card title="Evidence" subtitle="Newest 100 items, by vault state and commitment class.">
      <LiveView load={load} what="evidence">
        {(items) => (
          <div className="flex flex-col gap-3">
            <p className="text-2xl font-semibold tabular-nums text-ink-1" data-testid="evidence-count">{items.length}<span className="ml-2 text-[12px] font-normal text-ink-3">item(s) in window</span></p>
            <CountList label="Evidence by vault state" rows={countBy(items, (e) => e.state).map((c) => ({ key: c.key, label: EVIDENCE_STATE[c.key]?.label ?? c.key, n: c.n }))} />
            <CountList label="Evidence by commitment class" link={href('evidence-vault')}
              rows={countBy(items, (e) => registryStatusHeadline(e.registry_status).cls).map((c) => ({ key: c.key, label: CLASS_LABEL[c.key as AssuranceClass] ?? c.key, n: c.n, cls: c.key }))} />
          </div>
        )}
      </LiveView>
    </Card>
  );
}

function RegistrySummary() {
  const store = useStore();
  const load = useLive('registry:intents', (signal) => store.endpoints.listIntents({ signal }));
  return (
    <Card title="Registry commitments" subtitle="Newest 200 intents by assurance class.">
      <LiveView load={load} what="Registry intents">
        {({ items }) => (
          <div className="flex flex-col gap-3">
            <UpstreamNotice kinds={new Set(items.map((i) => i.upstream_kind))} />
            <CountList label="Intents by assurance class" link={href('registry')}
              rows={countBy(items, (i) => intentHeadline(i).cls).map((c) => ({ key: c.key, label: CLASS_LABEL[c.key as AssuranceClass] ?? c.key, n: c.n, cls: c.key }))} />
          </div>
        )}
      </LiveView>
    </Card>
  );
}

function PackageSummaryCard() {
  const store = useStore();
  const load = useLive('packages:list', (signal) => store.endpoints.listPackages({ signal }));
  return (
    <Card title="Verification packages" subtitle="By lifecycle state. Release is not verification.">
      <LiveView load={load} what="packages">
        {(items) => <CountList label="Packages by state" link={href('independent-verification')} rows={countBy(items, (p) => p.state).map((c) => ({ key: c.key, label: PACKAGE_STATE[c.key]?.label ?? c.key, n: c.n }))} />}
      </LiveView>
    </Card>
  );
}
