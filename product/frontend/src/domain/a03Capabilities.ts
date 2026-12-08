/**
 * Canonical capability sets per A03 projection (FRONTEND_FUNCTIONAL_SPECIFICATION "Supporting
 * modules and capabilities"; ROLE_CAPABILITY_MATRIX.csv 42fa308a…). Presentation-layer
 * projection only: frontend visibility is not authorization.
 */
import { findGrant, READ_OPS } from './permissions';

export const A03_CAPS = {
  socEvents: ['CAP-13-01'],
  socAlerts: ['CAP-13-02', 'CAP-14-01'],
  socGaps: ['CAP-14-02'],
  soc: ['CAP-13-01', 'CAP-13-02', 'CAP-14-01', 'CAP-14-02'],
  cti: ['CAP-16-01', 'CAP-16-02', 'CAP-16-03'],
  ctiSharing: ['CAP-17-02'],
  ctiAll: ['CAP-16-01', 'CAP-16-02', 'CAP-16-03', 'CAP-17-02'],
  ml: ['CAP-18-02', 'CAP-18-03'],
  nlp: ['CAP-19-01', 'CAP-19-02'],
  llm: ['CAP-20-01', 'CAP-20-02'],
  ai: ['CAP-18-02', 'CAP-18-03', 'CAP-19-01', 'CAP-19-02', 'CAP-20-01', 'CAP-20-02'],
  registry: ['CAP-12-01', 'CAP-12-02', 'CAP-12-03', 'CAP-12-04'],
} as const;

/** True when the actor holds any read-class operation (READ_OPS) on any of `caps`. */
export function hasA03Projection(actorId: string, caps: readonly string[]): boolean {
  return caps.some((c) => READ_OPS.some((o) => findGrant(actorId, c, o)));
}
