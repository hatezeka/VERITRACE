/**
 * Plain-language presentation of the section inventory and of role codes.
 *
 * Presentation only: the inventory (domain/inventory.ts) and the server's role codes are unchanged and remain the
 * single source of truth. The main views show the plain wording below; the inventory's internal identifiers and
 * engineering notes are shown only in "About this version" → "Technical details".
 */
import type { Integration, SectionId } from '../domain/inventory';

export type Availability = 'AVAILABLE' | 'PARTLY_AVAILABLE' | 'COMING_SOON';

/** How a section's integration state reads to a user. Derived from the inventory, never set independently. */
export const AVAILABILITY: Record<Integration, Availability> = {
  LIVE_GENUINE: 'AVAILABLE',
  LIVE_LABORATORY: 'AVAILABLE',
  PARTIALLY_INTEGRATED: 'PARTLY_AVAILABLE',
  CONTROLLED_FIXTURE: 'PARTLY_AVAILABLE',
  BACKEND_UNAVAILABLE: 'COMING_SOON',
  NOT_IMPLEMENTED: 'COMING_SOON',
};

export const AVAILABILITY_LABEL: Record<Availability, string> = {
  AVAILABLE: 'Available',
  PARTLY_AVAILABLE: 'Partly available',
  COMING_SOON: 'Coming soon',
};

/** One plain sentence or two per section: what works and what is not available in this version. */
export const PLAIN_SUMMARY: Record<SectionId, string> = {
  'DASH-01': 'Live counts of evidence, commitments, packages and verification outcomes. Trust scores and risk levels are not available in this version.',
  'DASH-02': 'Evidence intake and storage with read-back verification, and Digital Forensics examinations. The list shows the 100 most recent items. Retention, legal holds and production encryption at rest are not available in this version.',
  'DASH-03': 'The provenance graph of one evidence item at a time, beside its integrity lineage. Graph edges are recorded assertions, not proven facts. Time-scoped and snapshot views are not available in this version.',
  'DASH-04': 'Custody actions with distinct approval, decline, challenge and correction. Custody records are not signed, and receipt attestation is not available in this version.',
  'DASH-05': 'Case lists, details, lifecycle steps, evidence references, findings and custody handoff requests. Creating a case is not available in the console.',
  'DASH-06': 'Events and alerts with their permitted lifecycle actions. Rule preparation, time windows and coverage review are not available in the console.',
  'DASH-07': 'Exact threat-intelligence versions, activation, revocation and matches, with read-only BCBCTI status. Source assessment is not available in the console.',
  'DASH-08': 'Not connected to the console in this version.',
  'DASH-09': 'Registry commitments and their verification. In this laboratory the Registry is a labelled TEST DOUBLE, so its results are simulated, not genuine.',
  'DASH-10': 'Verification packages and in-console diagnostic runs. A recipient verifies a downloaded package independently with the command-line verifier.',
  'DASH-11': 'Verification packages are the only reports in this version. Incident, trust and audit reports are not available.',
  'DASH-12': 'The security and custody audit trail, with server-side filters and hash-chain verification. Purpose and policy version are not recorded in audit entries.',
  'DASH-13': 'Asset inventory and collector enrolment are not available in this version.',
  'DASH-14': 'Only the current tenant is shown (in the header). Organization management is not available in this version.',
  'DASH-15': 'A read-only list of users and your own permissions. Enrolling, suspending or revoking users is not available in this version.',
  'DASH-16': 'Live dependency and queue status. Backup and restore status is not available in this version.',
};

/** Readable names for the server's role codes. An unknown code is shown as it is, never hidden. */
export const ROLE_LABEL: Readonly<Record<string, string>> = {
  'ACT-ANALYST': 'Analyst',
  'ACT-AUDITOR': 'Security auditor',
  'ACT-COLLECTOR': 'Collector',
  'ACT-CTI': 'Threat intelligence analyst',
  'ACT-CUSTODIAN': 'Evidence custodian',
  'ACT-FORENSIC': 'Forensic examiner',
  'ACT-INCIDENT': 'Incident handler',
  'ACT-INTEGRATION': 'Integration service',
  'ACT-ORG-ADMIN': 'Organization administrator',
  'ACT-PLATFORM': 'Platform administrator',
  'ACT-SOC-MANAGER': 'SOC manager',
  'ACT-STAKEHOLDER': 'Stakeholder',
  'ACT-VERIFIER': 'Verifier',
  'ACT-WORKER': 'Worker service',
};

export function roleLabel(code: string): string {
  return ROLE_LABEL[code] ?? code;
}

export function roleLabels(codes: readonly string[]): string {
  return codes.map(roleLabel).join(', ');
}

/** The former sidebar footer, kept verbatim for "Technical details". */
export const BUILD_NOTE = 'Master Architecture V3.0 · P33 live console (F03.01) · MEC04.02 + MEC05 (mec05.v1) API';

/** Strings that must not appear in the main views (outside "About this version"). Checked by tests. */
export const DEVELOPMENT_MARKERS = ['PARTIAL', 'DASH-', 'CAP-', 'MEC0', 'PD-0', 'P33', 'F03.01', 'Master Architecture'] as const;
