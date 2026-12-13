import type { ReactNode } from 'react';
import { Dialog } from '../../components/ui/Dialog';
import { INVENTORY, INTEGRATION_LABEL } from '../domain/inventory';
import { AVAILABILITY, AVAILABILITY_LABEL, BUILD_NOTE, PLAIN_SUMMARY, type Availability } from './presentation';

const PILL: Record<Availability, string> = {
  AVAILABLE: 'border-st-info/50 text-st-info',
  PARTLY_AVAILABLE: 'border-st-missing/50 text-st-missing',
  COMING_SOON: 'border-line text-ink-3',
};

/**
 * The one place that lists which areas of this version are complete, partial or coming soon. Plain language first;
 * the inventory's internal identifiers and engineering notes appear only in the collapsed "Technical details".
 */
export function AboutVersionDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  return (
    <Dialog open={open} onClose={onClose} title="About this version"
      description="VERITRACE console, laboratory version. What each area can do in this version.">
      <div className="flex flex-col gap-4 text-[13px] text-ink-2" data-testid="about-version">
        <ul className="flex flex-col gap-2.5">
          {INVENTORY.map((s) => {
            const a = AVAILABILITY[s.integration];
            return (
              <li key={s.id} data-section={s.id} data-availability={a}>
                <span className="flex items-center gap-2">
                  <span className="font-semibold text-ink-1">{s.name}</span>
                  <span className={`rounded border px-1 text-[10.5px] font-semibold uppercase tracking-wide ${PILL[a]}`}>{AVAILABILITY_LABEL[a]}</span>
                </span>
                <span className="block text-[12.5px]">{PLAIN_SUMMARY[s.id]}</span>
              </li>
            );
          })}
        </ul>
        <details className="rounded border border-line" data-testid="about-technical-details">
          <summary className="cursor-pointer px-3 py-2 text-[12.5px] font-semibold text-ink-1">Technical details</summary>
          <div className="flex flex-col gap-3 border-t border-line px-3 py-2 text-[12px]">
            <p className="font-mono text-[11px] text-ink-3">{BUILD_NOTE}</p>
            {INVENTORY.map((s) => (
              <TechnicalEntry key={s.id} title={`${s.id} ${s.name} · ${INTEGRATION_LABEL[s.integration]}`}>
                <p>{s.limitation}</p>
                {s.capabilities.length > 0 && (
                  <ul className="list-disc pl-5">
                    {s.capabilities.map((c) => <li key={c.id}><span className="font-mono">{c.id}</span> {c.status.toLowerCase().replace('_', ' ')}: {c.note}</li>)}
                  </ul>
                )}
                {s.supporting && s.supporting.length > 0 && (
                  <ul className="list-disc pl-5">
                    {s.supporting.map((c) => <li key={c.id}><span className="font-mono">{c.id}</span> {c.status.toLowerCase().replace('_', ' ')} ({c.decision}): {c.note}</li>)}
                  </ul>
                )}
                {s.dependencies.length > 0 && (
                  <ul className="list-disc pl-5">
                    {s.dependencies.map((d) => <li key={d.requirement}><span className="font-semibold">{d.owner}:</span> {d.requirement}</li>)}
                  </ul>
                )}
              </TechnicalEntry>
            ))}
          </div>
        </details>
      </div>
    </Dialog>
  );
}

function TechnicalEntry({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section>
      <h3 className="font-mono text-[11.5px] font-semibold text-ink-1">{title}</h3>
      {children}
    </section>
  );
}
