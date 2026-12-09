import { arr, int, literal, nullable, obj, opt, str, uuid, type Decoded } from './decode';

export const incidentStates = ['OPEN', 'TRIAGE', 'INVESTIGATING', 'REVIEW', 'HOLD', 'CLOSED', 'REOPENED'] as const;
const common = {
  incident_id: uuid, title: str, state: literal(...incidentStates), revision: int,
  case_revision: int, owner: uuid, assignees: arr(uuid),
};
const contract = literal('veritrace.soc-cti.view/v1');

export const IncidentList = obj({
  contract, status: literal('ok'), next_cursor: opt(uuid),
  data: obj({ entity: literal('INCIDENT_LIST'), items: arr(obj(common)) }),
});

export const IncidentDetail = obj({
  contract, status: literal('ok'),
  data: obj({
    entity: literal('INCIDENT'), ...common,
    hold: nullable(obj({ reason: str, from: literal(...incidentStates) })),
  }),
});

export type Incident = Decoded<typeof IncidentDetail>['data'];
export type IncidentAction = 'triage' | 'investigate' | 'review' | 'hold' | 'resume' | 'return' | 'close' | 'resume-after-reopen';
export type IncidentFilter = typeof incidentStates[number];
