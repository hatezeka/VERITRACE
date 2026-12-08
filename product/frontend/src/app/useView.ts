import { useCallback, useEffect, useState } from 'react';
import type { ViewResult } from '../domain/viewModels';

export type LoadState<T> = { state: 'loading' } | ViewResult<T>;

/**
 * Run an adapter read and expose loading → result. Stale responses (from earlier deps) are
 * discarded so a slow old query can never overwrite a newer scope's result.
 */
export function useView<T>(fetcher: () => Promise<ViewResult<T>>, deps: readonly unknown[]): [LoadState<T>, () => void] {
  const [state, setState] = useState<LoadState<T>>({ state: 'loading' });
  const [nonce, setNonce] = useState(0);
  useEffect(() => {
    let live = true;
    setState({ state: 'loading' });
    fetcher().then(
      (r) => live && setState(r),
      (e: unknown) =>
        live &&
        setState({
          state: 'error',
          message: e instanceof Error ? e.message.slice(0, 200) : 'Unexpected adapter failure',
          correlationId: 'corr-client-local',
          provenance: { mode: 'NONE', fixtureSet: 'none', adapter: 'client' },
        }),
    );
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, nonce]);
  const reload = useCallback(() => setNonce((n) => n + 1), []);
  return [state, reload];
}
