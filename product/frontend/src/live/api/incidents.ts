import { arr, bool, code, int, literal, nullable, obj, opt, str, uuid, type Decoded } from './decode';
import { CustodyAction } from './mec05';

export const incidentStates = ['OPEN', 'TRIAGE', 'INVESTIGATING', 'REVIEW', 'HOLD', 'CLOSED', 'REOPENED'] as const;
const common = {
  incident_id: uuid, title: str, state: literal(...incidentStates), revision: int,
  case_revision: int, owner: uuid, assignees: arr(uuid),
};
const contract = literal('veritrace.soc-cti.view/v1');
const evidenceRef = obj({ kind: code, ref_id: str, version: opt(str), digest: opt(str), note: opt(str) });

export const IncidentList = obj({
  contract, status: literal('ok'), next_cursor: opt(uuid),
  data: obj({ entity: literal('INCIDENT_LIST'), items: arr(obj(common)) }),
});

export const IncidentDetail = obj({
  contract, status: literal('ok'),
  data: obj({
    entity: literal('INCIDENT'), ...common,
    hold: nullable(obj({ reason: str, from: literal(...incidentStates) })),
    evidence: arr(evidenceRef),
    findings: arr(obj({ finding_id: uuid, statement: str, basis: code, version: int, review_status: code })),
    handoffs: arr(obj({
      handoff_id: uuid, state: code, purpose: str, requested_by: uuid, recipient: str, release_performed: bool,
      evidence: arr(evidenceRef), custody: opt(arr(obj({ evidence_id: uuid, action_id: uuid, state: nullable(code) }))),
    })),
  }),
});

export const HandoffCustodyProposal = obj({ contract, status: literal('ok'), data: CustodyAction });

export type Incident = Decoded<typeof IncidentDetail>['data'];
export type IncidentAction = 'triage' | 'investigate' | 'review' | 'hold' | 'resume' | 'return' | 'close'
  | 'resume-after-reopen' | 'reopen' | 'evidence' | 'finding' | 'handoff' | 'handoff-decision';
export type IncidentFilter = typeof incidentStates[number];
