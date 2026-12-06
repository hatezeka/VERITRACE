import { AppProvider } from './app/AppContext';
import { AppShell } from './app/AppShell';
import { ErrorBoundary } from './app/ErrorBoundary';
import type { DataAdapter, FixtureScenario } from './data/adapters/types';

export function App(props: { adapter?: DataAdapter; initialScenario?: FixtureScenario; latencyMs?: number }) {
  return (
    <ErrorBoundary label="Application">
      <AppProvider {...props}>
        <AppShell />
      </AppProvider>
    </ErrorBoundary>
  );
}
