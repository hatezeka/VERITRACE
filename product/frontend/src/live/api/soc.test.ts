import { describe, expect, it } from 'vitest';
import { decode } from './decode';
import { SocEventList } from './soc';

const page = (next_cursor: unknown) => ({
  contract: 'veritrace.soc-cti.view/v1', status: 'ok', next_cursor, data: { entity: 'EVENT_LIST', items: [] },
});
// Same construction as api_soc._event_cursor_encode: base64url (no padding) of [receipt_time, event_id].
const token = btoa(JSON.stringify(['2026-12-10T00:00:00+00:00', '4f2c1a9e-0d4b-4c51-9a7e-2b8f3c6d1e00']))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

describe('SOC event list cursor (PRB-CL-27)', () => {
  it('accepts the opaque (receipt_time, event_id) cursor the backend issues, and its absence', () => {
    expect(decode(SocEventList, page(token)).next_cursor).toBe(token);
    expect(decode(SocEventList, page(null)).next_cursor).toBeNull();
    expect(decode(SocEventList, page(undefined)).next_cursor).toBeNull();
  });

  it('rejects a cursor that is not a bounded base64url token', () => {
    for (const bad of ['', 'a b', 'x'.repeat(201), '../../etc', 'abc=', 42]) {
      expect(() => decode(SocEventList, page(bad))).toThrow();
    }
  });
});
