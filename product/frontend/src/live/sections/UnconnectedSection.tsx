import { ExternalLink, Unplug } from 'lucide-react';
import { SectionHeader } from '../ui/core';
import type { SectionInventory } from '../domain/inventory';
import { Card } from '../../components/ui/Card';

/**
 * A canonical section without a published backend. It displays NO data: neither fixtures nor placeholders
 * that could be mistaken for live results. It names the dependency and links to the separate
 * controlled-fixture reference console, which opens in its own page with its own synthetic-data banner.
 */
export function UnconnectedSection({ inv }: { inv: SectionInventory }) {
  return (
    <div className="flex flex-col gap-4" data-testid="unconnected-section">
      <SectionHeader inv={inv} />
      <Card title="Why nothing is shown" subtitle="No live data exists for this section in the qualified product.">
        <div className="flex flex-col gap-3 text-[13px] text-ink-2">
          <p className="inline-flex items-center gap-2"><Unplug aria-hidden="true" size={15} /> No published backend operation implements this section yet. This console never substitutes fixture or example data for live data.</p>
          <div>
            <h2 className="mb-1 text-[12px] font-semibold uppercase tracking-wide text-ink-3">Required backend</h2>
            <ul className="list-disc pl-5">
              {inv.dependencies.map((d) => <li key={d.requirement}><span className="font-semibold">{d.owner}:</span> {d.requirement}</li>)}
            </ul>
          </div>
          {inv.fixtureReference && (
            <p>
              A reference design for this section ({inv.fixtureReference}, synthetic data only) is available in the separate{' '}
              <a className="inline-flex items-center gap-1 text-accent underline-offset-2 hover:underline" href={`/fixture.html#/${inv.slug}`} target="_blank" rel="noopener noreferrer">
                controlled-fixture reference console <ExternalLink aria-hidden="true" size={12} /><span className="sr-only">(opens in a new tab, synthetic data)</span>
              </a>.
            </p>
          )}
        </div>
      </Card>
    </div>
  );
}
