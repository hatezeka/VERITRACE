import { useCallback, useEffect, useEffectEvent, useState } from 'react';
import type { ViewResult } from '../domain/viewModels';

export type LoadState<T> = { state: 'loading' } | ViewResult<T>;
const LOADING = { state: 'loading' } as const;

/**
 * Run an adapter read and expose loading → result. Stale responses (from earlier deps) are
 * discarded so a slow old query can never overwrite a newer scope's result.
 */
export function useView<T>(fetcher: () => Promise<ViewResult<T>>, deps: readonly unknown[]): [LoadState<T>, () => void] {
  const [view, setView] = useState<{ request: readonly unknown[]; result: LoadState<T> }>({
    request: deps, result: LOADING,
  });
  const { request, result } = view;
  const sameInputs = request.length === deps.length && request.every((value, index) => Object.is(value, deps[index]));
  if (!sameInputs) setView({ request: deps, result: LOADING });
  const read = useEffectEvent(fetcher);

  useEffect(() => {
    let live = true;
    void (async () => {
      let next: LoadState<T>;
      try {
        next = await read();
      } catch (e) {
        next = {
          state: 'error',
          message: e instanceof Error ? e.message.slice(0, 200) : 'Unexpected adapter failure',
          correlationId: 'corr-client-local',
          provenance: { mode: 'NONE', fixtureSet: 'none', adapter: 'client' },
        };
      }
      if (live) setView((current) => current.request === request ? { request, result: next } : current);
    })();
    return () => {
      live = false;
    };
  }, [request]);
  const reload = useCallback(() => setView(({ request }) => ({ request: [...request], result: LOADING })), []);
  return [sameInputs ? result : LOADING, reload];
}
