import { FlaskConical } from 'lucide-react';
import { useApp } from './AppContext';
import { FIXTURE_SCENARIOS, type FixtureScenario } from '../data/adapters/types';
import { FIXTURE_SET } from '../data/adapters/synthetic/fixtures';
import { FORENSIC_FIXTURE_SET } from '../data/adapters/synthetic/forensicFixtures';
import { A03_FIXTURE_SET } from '../data/adapters/synthetic/a03FixtureSet';
import { A04_FIXTURE_SET } from '../data/adapters/synthetic/a04FixtureSet';

const LABEL: Record<FixtureScenario, string> = {
  nominal: 'Nominal fixtures',
  empty: 'Empty results',
  partial: 'Partial results',
  unavailable: 'Dependency unavailable',
  error: 'Query error',
  slow: 'Slow loading (2.5 s)',
};

/** Always-visible mock-mode indicator (A01-11). Not dismissible. */
export function MockBanner() {
  const { scenario, setScenario, adapter } = useApp();
  return (
    <div role="region" aria-label="Prototype data mode" data-testid="mock-banner" className="flex flex-wrap items-center gap-x-4 gap-y-1 bg-synthetic px-3 py-1.5 text-xs text-synthetic-ink sm:px-5">
      <p className="flex items-center gap-1.5 font-semibold">
        <FlaskConical aria-hidden="true" size={14} />
        MOCK MODE — synthetic data only<span className="hidden sm:inline"> ({FIXTURE_SET} + {FORENSIC_FIXTURE_SET} + {A03_FIXTURE_SET} + {A04_FIXTURE_SET}, adapter: {adapter.id})</span>.
      </p>
      <p className="w-full sm:w-auto sm:flex-1">
        <span className="md:hidden">Not connected to any backend or integration.</span>
        <span className="hidden md:inline">Not connected to any VERITRACE backend, SOC/SIEM engine, model, Registry, chain or BCBCTI. Nothing shown is a real incident, asset, identity, indicator, model result or commitment.</span>
      </p>
      <label className="flex items-center gap-1.5 font-semibold">
        Fixture scenario
        <select
          value={scenario}
          onChange={(e) => setScenario(e.target.value as FixtureScenario)}
          className="h-6 rounded border border-synthetic-ink/40 bg-transparent px-1 text-xs font-normal text-synthetic-ink"
        >
          {FIXTURE_SCENARIOS.map((s) => (
            <option key={s} value={s} className="text-black">
              {LABEL[s]}
            </option>
          ))}
        </select>
      </label>
    </div>
  );
}
