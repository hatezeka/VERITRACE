import { arr, code, int, isoTime, literal, obj, opt, str, uuid, type Decoded } from './decode';

const contract = literal('veritrace.soc-cti.view/v1');
const status = literal('ok');
export const alertStates = ['OPEN', 'TRIAGED', 'ESCALATED', 'CLOSED', 'REOPENED'] as const;
const state = literal(...alertStates);
const uncertainty = obj({ level: code, reasons: arr(code) });
const reference = obj({ kind: code, ref_id: str, version: opt(str), digest: opt(str) });
const common = { alert_id: uuid, state, revision: int, severity: code, occurrences: int, incident_id: opt(uuid) };
const event = obj({
  entity: literal('EVENT'), event_id: uuid, revision: int, parse_state: code, digest: str,
  times: obj({ receipt_time: isoTime }), uncertainty,
});

export const SocEventList = obj({ contract, status, next_cursor: opt(uuid),
  data: obj({ entity: literal('EVENT_LIST'), items: arr(event, 100) }),
});
export const SocEventDetail = obj({ contract, status, data: event });
export const SocAlertList = obj({ contract, status, next_cursor: opt(uuid), data: obj({ entity: literal('ALERT_LIST'),
  items: arr(obj({ ...common, rule_id: str, rule_version: int, family: code, last_seen: isoTime }), 100),
}) });
export const SocAlert = obj({ contract, status, data: obj({ entity: literal('ALERT'), ...common,
  rule: obj({ rule_id: str, rule_version: int }), uncertainty, events: arr(reference), detections: arr(reference),
  allowed_transitions: arr(state),
}) });

export type Alert = Decoded<typeof SocAlert>['data'];
export type AlertAction = 'triage' | 'escalate' | 'close' | 'reopen' | 'retriage';
export type AlertFilter = typeof alertStates[number];
