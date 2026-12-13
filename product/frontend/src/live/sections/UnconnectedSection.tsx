import { ExternalLink, Unplug } from 'lucide-react';
import { SectionHeader } from '../ui/core';
import type { SectionInventory } from '../domain/inventory';
import { Card } from '../../components/ui/Card';

/**
 * A canonical section without a published backend ("Coming soon"). It displays NO data: neither fixtures nor
 * placeholders that could be mistaken for live results. Its engineering dependency is listed in "About this
 * version" → "Technical details". It links to the separate synthetic design preview (the controlled-fixture
 * console), which opens in its own page with its own synthetic-data banner.
 */
export function UnconnectedSection({ inv }: { inv: SectionInventory }) {
  return (
    <div className="flex flex-col gap-4" data-testid="unconnected-section">
      <SectionHeader inv={inv} />
      <Card title="Why nothing is shown" subtitle="This section is not available in this version.">
        <div className="flex flex-col gap-3 text-[13px] text-ink-2">
          <p className="inline-flex items-center gap-2"><Unplug aria-hidden="true" size={15} /> This section has no data source yet, so nothing is shown. This console never substitutes example data for real data.</p>
          {inv.fixtureReference && (
            <p>
              A design preview of this section, with synthetic data only, is available as a separate{' '}
              <a className="inline-flex items-center gap-1 text-accent underline-offset-2 hover:underline" href={`/fixture.html#/${inv.slug}`} target="_blank" rel="noopener noreferrer">
                design preview (synthetic data) <ExternalLink aria-hidden="true" size={12} /><span className="sr-only">(opens in a new tab, synthetic data)</span>
              </a>.
            </p>
          )}
        </div>
      </Card>
    </div>
  );
}
