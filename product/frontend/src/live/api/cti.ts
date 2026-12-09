import { arr, bool, code, DecodeError, int, isoTime, json, literal, obj, opt, str, uuid, type Decoded, type Decoder } from './decode';

const contract = literal('veritrace.soc-cti.view/v1');
const status = literal('ok', 'partial');
const textOnly = obj({ render: literal('TEXT_ONLY'), value: json });
const flag = (expected: boolean): Decoder<boolean> => (value, path) => {
  if (bool(value, path) !== expected) throw new DecodeError(path, String(expected), String(value));
  return expected;
};
const version = obj({
  entity: literal('CTI_OBJECT'), key: str, stix_id: str, version: str, digest: str, state: code, collection_id: str,
  revision: int, activation: opt(obj({ outcome: literal('BLOCKED'), reason: code })),
  history: arr(obj({ actor: opt(str), from: opt(code), to: code })),
});
const match = obj({ entity: literal('INTELLIGENCE_MATCH'), match_id: uuid, classification: str, source_id: str,
  event_time: isoTime, observable: obj({ type: code, value: textOnly }),
  uncertainty: obj({ level: code, reasons: arr(code) }), not_proof_of_compromise: flag(true), explanation: str,
});
const grant = obj({ entity: literal('CTI_AUDIENCE_GRANT'), grant_id: uuid, audience_id: str, state: code,
  collection_id: str, requested_by: uuid, decided_by: opt(uuid), revision: int,
});

export const CtiVersion = obj({ contract, status, missing_parts: opt(arr(code)), data: version });
export const CtiMatches = obj({ contract, status, next_cursor: opt(uuid),
  data: obj({ entity: literal('INTELLIGENCE_MATCH_LIST'), items: arr(match, 100), withheld: opt(int) }),
});
export const CtiMatch = obj({ contract, status, data: match });
export const CtiGrant = obj({ contract, status, data: grant });
export const CtiGrants = obj({ contract, status, data: obj({ entity: literal('CTI_AUDIENCE_GRANT_LIST'), items: arr(grant, 1000) }) });
export const BcbctiTracking = obj({ contract, status, missing_parts: opt(arr(code)), next_cursor: opt(str),
  data: obj({ entity: literal('BCBCTI_STATUS_TRACKING'), tracking_id: uuid,
    observations: arr(obj({ seq: int, aggregate: code, upstream_kind: code, http_status: opt(int),
      observed_at: isoTime, response_sha256: opt(str) }), 100) }),
});
export const BcbctiObservation = obj({ contract, status,
  data: obj({ entity: literal('BCBCTI_STATUS_OBSERVATION'), tracking_id: uuid, upstream_kind: code, polls: int,
    resend_performed: flag(false), final: obj({ aggregate: code, reason: opt(code), terminal: bool }) }),
});
export const BcbctiReconciliation = obj({ contract, status,
  data: obj({ entity: literal('BCBCTI_RECONCILIATION'), key: str, upstream_kind: code, manifest_completeness: code,
    binding: obj({ binding: code, reason: opt(code) }), artifact: opt(obj({ result: code, reason: opt(code) })) }),
});

export type IndicatorMatch = Decoded<typeof CtiMatch>['data'];
export type IndicatorVersion = Decoded<typeof CtiVersion>['data'];
export type AudienceGrant = Decoded<typeof CtiGrant>['data'];
export type Reconciliation = Decoded<typeof BcbctiReconciliation>['data'];
