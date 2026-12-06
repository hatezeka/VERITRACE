/**
 * The sixteen canonical dashboard sections (MASTER_ARCHITECTURE_V3.0 `dashboard`, verified
 * against the generated canonical projection in canonical.test.ts). Names and IDs are canonical.
 * `a01` marks the four A01 sections (kept for A01 regression); `stage` marks every developed
 * prototype section (A01, A02, A03 or A04). Sections without a stage are PLANNED; after A04 none remain.
 *
 * Capability lists come from the "Supporting modules and capabilities" rows of
 * FRONTEND_FUNCTIONAL_SPECIFICATION.md and are used only for the simulated navigation projection.
 */
import type { ComponentType } from 'react';
import {
  LayoutDashboard, Vault, GitBranch, Link2, Siren, Radar, ShieldHalf, BrainCircuit, BookLock,
  BadgeCheck, FileText, ScrollText, Server, Building2, Users, Activity,
} from 'lucide-react';

export type SectionId =
  | 'DASH-01' | 'DASH-02' | 'DASH-03' | 'DASH-04' | 'DASH-05' | 'DASH-06' | 'DASH-07' | 'DASH-08'
  | 'DASH-09' | 'DASH-10' | 'DASH-11' | 'DASH-12' | 'DASH-13' | 'DASH-14' | 'DASH-15' | 'DASH-16';

export interface SectionDef {
  id: SectionId;
  name: string;
  slug: string;
  modules: string[];
  capabilities: string[];
  /** For A01 sections: capabilities whose non-execute grant yields the prototype projection (same rule as the synthetic adapter). */
  projectionCapabilities?: string[];
  a01: boolean;
  /** Prototype stage that developed this section; absent means PLANNED (not implemented). */
  stage?: 'A01' | 'A02' | 'A03' | 'A04';
  group: 'Overview' | 'Evidence' | 'Operations' | 'Trust & Verification' | 'Administration';
  icon: ComponentType<{ size?: number; 'aria-hidden'?: boolean | 'true'; className?: string }>;
  purpose: string;
  primaryUsers: string;
}

export const SECTIONS: readonly SectionDef[] = [
  { id: 'DASH-01', name: 'Command', slug: 'command', projectionCapabilities: ['CAP-21-01', 'CAP-21-02', 'CAP-23-03'], stage: 'A01', modules: ['M21', 'M23'], capabilities: ['CAP-21-01', 'CAP-21-02', 'CAP-23-03'], a01: true, group: 'Overview', icon: LayoutDashboard, purpose: 'Summarize evidence and incident state with the operational risk stated separately.', primaryUsers: 'SOC manager, analyst, incident investigator and authorized stakeholder' },
  { id: 'DASH-02', name: 'Evidence Vault', slug: 'evidence-vault', projectionCapabilities: ['CAP-08-01', 'CAP-08-02'], stage: 'A02', modules: ['M08'], capabilities: ['CAP-08-01', 'CAP-08-02', 'CAP-08-03'], a01: false, group: 'Evidence', icon: Vault, purpose: 'Locate exact preserved or separately derived evidence and manage authorized lifecycle.', primaryUsers: 'Custodian, forensic/incident investigator and scoped auditor' },
  { id: 'DASH-03', name: 'Evidence Provenance', slug: 'evidence-provenance', projectionCapabilities: ['CAP-10-01', 'CAP-10-02'], stage: 'A02', modules: ['M10'], capabilities: ['CAP-10-01', 'CAP-10-02'], a01: false, group: 'Evidence', icon: GitBranch, purpose: 'Reconstruct typed relationships and disagreements within an authorized path budget.', primaryUsers: 'Forensic investigator, custodian, analyst, auditor or scoped verifier' },
  { id: 'DASH-04', name: 'Chain of Custody', slug: 'chain-of-custody', projectionCapabilities: ['CAP-11-01', 'CAP-11-02'], stage: 'A02', modules: ['M11'], capabilities: ['CAP-11-01', 'CAP-11-02'], a01: false, group: 'Evidence', icon: Link2, purpose: 'Show custody history, authority and transfer receipts for exact version.', primaryUsers: 'Evidence custodian, forensic/incident investigator, auditor and authorized verifier' },
  { id: 'DASH-05', name: 'Incident Management', slug: 'incident-management', projectionCapabilities: ['CAP-15-01', 'CAP-15-02'], stage: 'A02', modules: ['M15'], capabilities: ['CAP-15-01', 'CAP-15-02'], a01: false, group: 'Operations', icon: Siren, purpose: 'Triage, track and review an evidence-linked incident.', primaryUsers: 'SOC manager, incident and forensic investigators, analysts and custodians' },
  { id: 'DASH-06', name: 'SOC', slug: 'soc', projectionCapabilities: ['CAP-13-01', 'CAP-13-02', 'CAP-14-01', 'CAP-14-02'], stage: 'A03', modules: ['M13', 'M14'], capabilities: ['CAP-13-01', 'CAP-13-02', 'CAP-14-01', 'CAP-14-02'], a01: false, group: 'Operations', icon: Radar, purpose: 'Inspect observations, detector basis, alerts and observable gaps.', primaryUsers: 'SOC managers, security analysts and incident investigators' },
  { id: 'DASH-07', name: 'Threat Intelligence', slug: 'threat-intelligence', projectionCapabilities: ['CAP-16-01', 'CAP-16-02', 'CAP-16-03', 'CAP-17-02'], stage: 'A03', modules: ['M16', 'M17'], capabilities: ['CAP-16-01', 'CAP-16-02', 'CAP-16-03', 'CAP-17-02'], a01: false, group: 'Operations', icon: ShieldHalf, purpose: 'Manage private, versioned intelligence and genuine exchange outcomes.', primaryUsers: 'CTI analysts, incident investigators and authorized auditors' },
  { id: 'DASH-08', name: 'Artificial Intelligence', slug: 'artificial-intelligence', projectionCapabilities: ['CAP-18-02', 'CAP-18-03', 'CAP-19-01', 'CAP-19-02', 'CAP-20-01', 'CAP-20-02'], stage: 'A03', modules: ['M18', 'M19', 'M20'], capabilities: ['CAP-18-02', 'CAP-18-03', 'CAP-19-01', 'CAP-19-02', 'CAP-20-01', 'CAP-20-02'], a01: false, group: 'Operations', icon: BrainCircuit, purpose: 'Request and inspect separately typed ML, NLP and LLM analysis and supporting evidence.', primaryUsers: 'Security/CTI analysts, incident and forensic investigators, reviewers' },
  { id: 'DASH-09', name: 'Registry', slug: 'registry', projectionCapabilities: ['CAP-12-01', 'CAP-12-02', 'CAP-12-03', 'CAP-12-04'], stage: 'A03', modules: ['M12'], capabilities: ['CAP-12-01', 'CAP-12-02', 'CAP-12-03', 'CAP-12-04'], a01: false, group: 'Trust & Verification', icon: BookLock, purpose: 'Observe Registry commitment and reconciliation for permitted evidence.', primaryUsers: 'Custodian, authorized operator, independent verifier and auditor' },
  { id: 'DASH-10', name: 'Independent Verification', slug: 'independent-verification', projectionCapabilities: ['CAP-22-01', 'CAP-22-02', 'CAP-22-03'], stage: 'A04', modules: ['M22'], capabilities: ['CAP-22-01', 'CAP-22-02', 'CAP-22-03'], a01: false, group: 'Trust & Verification', icon: BadgeCheck, purpose: 'View or reproduce per-check verification for the exact package.', primaryUsers: 'Independent recipient, auditor and scoped custodian' },
  { id: 'DASH-11', name: 'Reports', slug: 'reports', projectionCapabilities: ['CAP-23-02', 'CAP-23-03', 'CAP-23-05'], stage: 'A04', modules: ['M23'], capabilities: ['CAP-23-02', 'CAP-23-03', 'CAP-23-05'], a01: false, group: 'Trust & Verification', icon: FileText, purpose: 'Assemble and deliver approved, versioned reports with provenance.', primaryUsers: 'Incident managers, evidence custodians, reviewers and authorized stakeholders' },
  { id: 'DASH-12', name: 'Audit', slug: 'audit', projectionCapabilities: ['CAP-23-01', 'CAP-11-01'], stage: 'A04', modules: ['M11', 'M23'], capabilities: ['CAP-23-01', 'CAP-11-01'], a01: false, group: 'Trust & Verification', icon: ScrollText, purpose: 'Trace tenant security, custody, request and proof decisions.', primaryUsers: 'Security auditor, custodian and authorized ops reviewers' },
  { id: 'DASH-13', name: 'Assets', slug: 'assets', projectionCapabilities: ['CAP-04-01', 'CAP-04-02'], stage: 'A01', modules: ['M04'], capabilities: ['CAP-04-01', 'CAP-04-02', 'CAP-05-01'], a01: true, group: 'Administration', icon: Server, purpose: 'Manage scoped asset identity and time-resolved aliases for collection.', primaryUsers: 'Organization administrator, SOC staff and authorized collectors' },
  { id: 'DASH-14', name: 'Organizations', slug: 'organizations', projectionCapabilities: ['CAP-02-01', 'CAP-02-02'], stage: 'A01', modules: ['M02'], capabilities: ['CAP-02-01', 'CAP-02-02', 'CAP-03-02'], a01: true, group: 'Administration', icon: Building2, purpose: 'Manage scoped tenants, policies and memberships or inspect authorized metadata.', primaryUsers: 'Platform and organization administrators and assigned auditor' },
  { id: 'DASH-15', name: 'Users and Roles', slug: 'users-and-roles', projectionCapabilities: ['CAP-01-02', 'CAP-02-02', 'CAP-03-01'], stage: 'A01', modules: ['M01', 'M03'], capabilities: ['CAP-01-01', 'CAP-01-02', 'CAP-02-02', 'CAP-03-01', 'CAP-03-02'], a01: true, group: 'Administration', icon: Users, purpose: 'Enroll, scope and revoke identities and show effective access.', primaryUsers: 'Organization administrators, scoped platform identity administrators and auditors' },
  { id: 'DASH-16', name: 'System Health', slug: 'system-health', projectionCapabilities: ['CAP-24-01', 'CAP-24-02', 'CAP-24-03', 'CAP-24-04'], stage: 'A04', modules: ['M24'], capabilities: ['CAP-24-01', 'CAP-24-02', 'CAP-24-03', 'CAP-24-04'], a01: false, group: 'Administration', icon: Activity, purpose: 'Observe isolated services, resource status, queues, recovery and gate evidence.', primaryUsers: 'Platform operators and authorized audit viewers' },
];

export const SECTION_GROUPS = ['Overview', 'Evidence', 'Operations', 'Trust & Verification', 'Administration'] as const;

export const isDeveloped = (s: SectionDef): boolean => s.stage !== undefined;

export function sectionBySlug(slug: string): SectionDef | undefined {
  return SECTIONS.find((s) => s.slug === slug);
}
