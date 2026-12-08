/**
 * Permission PROJECTION from the canonical P07 role-capability matrix.
 *
 * This decides only what the prototype UI shows or enables for a SIMULATED actor. It is not
 * security enforcement: per ACTORS_AND_PERMISSIONS.md, M01/M02/M03 and the data plane decide.
 * A matrix entry is a MAXIMUM grantable operation (decision GRANTABLE_WITH_SCOPE), subject to
 * scope, purpose, version and state guards that this prototype cannot evaluate.
 */
import { CANONICAL_ACTORS, CANONICAL_CAPABILITIES, CANONICAL_GRANTS } from '../data/canonical/canonical.generated';

export type ActorId = (typeof CANONICAL_ACTORS)[number]['id'];
export type CapabilityId = (typeof CANONICAL_CAPABILITIES)[number]['id'];
export type Operation =
  | 'request' | 'prepare' | 'manage' | 'approve' | 'adjudicate' | 'read' | 'observe'
  | 'verify' | 'review' | 'release' | 'submit' | 'execute';

export interface Grant {
  actorId: string;
  capabilityId: string;
  operation: string;
  decision: string;
  guard: string;
}

export const GRANTS: readonly Grant[] = CANONICAL_GRANTS;
export const ACTORS = CANONICAL_ACTORS;
export const CAPABILITIES = CANONICAL_CAPABILITIES;

const index = new Map<string, Grant>();
for (const g of GRANTS) index.set(`${g.actorId}|${g.capabilityId}|${g.operation}`, g);

export function isKnownActor(id: unknown): id is ActorId {
  return typeof id === 'string' && ACTORS.some((a) => a.id === id);
}

/** Returns the matrix grant if the actor MAY be granted the operation; otherwise null (deny). */
export function findGrant(actorId: string, capabilityId: string, operation: Operation): Grant | null {
  return index.get(`${actorId}|${capabilityId}|${operation}`) ?? null;
}

export function operationsFor(actorId: string, capabilityId: string): string[] {
  return GRANTS.filter((g) => g.actorId === actorId && g.capabilityId === capabilityId).map((g) => g.operation);
}

export interface ActionProjection {
  allowed: boolean;
  /** Human-readable reason shown in disabled/denied states. */
  reason: string;
  grant: Grant | null;
}

/**
 * Project a UI action. `requesterId` enables the separation-of-duties guard (SC-19): an approve
 * action on a request created by the same principal is always projected as not allowed.
 */
export function projectAction(
  actorId: string,
  capabilityId: string,
  operation: Operation,
  opts: { principalId?: string; requesterId?: string } = {},
): ActionProjection {
  const grant = findGrant(actorId, capabilityId, operation);
  if (!grant) {
    return { allowed: false, reason: `${actorId} has no '${operation}' grant for ${capabilityId} in the canonical matrix`, grant: null };
  }
  if (operation === 'approve' && opts.principalId && opts.requesterId && opts.principalId === opts.requesterId) {
    return { allowed: false, reason: 'Separation of duties: requester cannot approve their own request', grant };
  }
  return { allowed: true, reason: `Grantable with scope: ${grant.guard}`, grant };
}

/** Dashboard projection visibility uses CAP-23-04 (read or observe) per the canonical matrix. */
export function canSeeDashboard(actorId: string): boolean {
  return Boolean(findGrant(actorId, 'CAP-23-04', 'read') ?? findGrant(actorId, 'CAP-23-04', 'observe'));
}

/** Operations whose grant yields a read projection in the prototype (execute is a service effect, not a UI read). */
export const READ_OPS: readonly Operation[] = ['read', 'observe', 'manage', 'approve', 'request', 'adjudicate', 'review', 'prepare', 'verify'];
