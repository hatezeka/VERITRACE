import type { ReactNode } from 'react';
import type { LoadState } from '../app/useView';
import { DeniedState, EmptyState, ErrorState, PartialNotice, Skeleton, UnavailableState } from './ui/States';
import { SyntheticBadge } from './ui/StatusBadge';
import { ACTORS, findGrant, READ_OPS } from '../domain/permissions';

export interface ViewStatesProps<T> {
  result: LoadState<T>;
  reload: () => void;
  children: (data: T) => ReactNode;
  emptyTitle?: string;
  emptyBody?: ReactNode;
  loadingLabel?: string;
  loadingLines?: number;
  /** Capabilities used to explain which simulated roles have a projection (public matrix data only). */
  deniedCapabilities?: string[];
}

/** Non-execute operations that yield a presentation projection. `verify` added in A02 (verifier slices); no A01 capability carries a verify grant. */
export { READ_OPS };

export function rolesWithProjection(caps: string[]): string[] {
  return ACTORS.filter((a) => caps.some((c) => READ_OPS.some((o) => findGrant(a.id, c, o)))).map((a) => a.name);
}

/** Single renderer for loading / ready / partial / empty / unavailable / error / denied. */
export function ViewStates<T>({ result, reload, children, emptyTitle, emptyBody, loadingLabel, loadingLines = 4, deniedCapabilities }: ViewStatesProps<T>) {
  switch (result.state) {
    case 'loading':
      return <Skeleton lines={loadingLines} label={loadingLabel ?? 'Loading synthetic projection'} />;
    case 'ready':
      return <div data-state="ready">{children(result.data)}</div>;
    case 'partial':
      return (
        <div className="flex flex-col gap-3" data-state-root="partial">
          <PartialNotice missingParts={result.missingParts} />
          {children(result.data)}
        </div>
      );
    case 'empty':
      return (
        <EmptyState title={emptyTitle}>
          {emptyBody}
          <p className="mt-1">
            As of {result.asOf} · <SyntheticBadge />
          </p>
        </EmptyState>
      );
    case 'unavailable':
      return <UnavailableState dependency={result.dependency} lastObserved={result.lastObserved} onRetry={reload} />;
    case 'error':
      return <ErrorState message={result.message} correlationId={result.correlationId} onRetry={reload} />;
    case 'denied': {
      const roles = deniedCapabilities ? rolesWithProjection(deniedCapabilities) : [];
      return (
        <DeniedState>
          <p>Your simulated role and tenant do not include this projection. No information about hidden records is shown.</p>
          {roles.length > 0 && <p className="mt-1">In the canonical matrix, a projection here is grantable to: {roles.join(', ')}.</p>}
          <p className="mt-1">Frontend visibility is a presentation simulation only; authorization is enforced by the backend.</p>
        </DeniedState>
      );
    }
  }
}
