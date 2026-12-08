/**
 * Local report generation for DASH-10/11/12/16 (print view, JSON, CSV). Nothing is uploaded, signed,
 * certified or submitted: files are produced in this browser only.
 *
 * Determinism: the JSON `content` is RFC 8785-canonical and its SHA-256 (`contentSha256`) excludes the
 * runtime metadata (`runtime.generatedAt`, `runtime.userAgentClass`). Identical inputs therefore yield
 * identical `content` and digest; only runtime metadata differs between generations.
 *
 * CSV: RFC 4180 quoting for every cell, CRLF line ends, and formula-injection neutralisation — a cell
 * whose first character is = + - @ TAB or CR is prefixed with an apostrophe (OWASP CSV Injection).
 */
import { bytesToHex, sha256, utf8 } from './bytes';
import { canonicalizeValue, type JsonValue } from './jcs';

export const REPORT_DISCLAIMER =
  'PROTOTYPE OUTPUT generated locally from SYNTHETIC data. Not signed, not certified, not court-admissible, not a P24 verification report and not an approved VERITRACE report type.';

export const MAX_REPORT_BYTES = 2 * 1024 * 1024;

const FORMULA_START = /^[=+\-@\t\r]/;

export function csvCell(v: unknown): string {
  let s = v === null || v === undefined ? '' : typeof v === 'string' ? v : typeof v === 'number' || typeof v === 'boolean' ? String(v) : JSON.stringify(v);
  if (FORMULA_START.test(s)) s = `'${s}`;
  return `"${s.replace(/"/g, '""')}"`;
}

export function toCsv(columns: readonly { key: string; label: string }[], rows: readonly Record<string, unknown>[], preamble: readonly string[] = []): string {
  const lines = [...preamble.map((p) => csvCell(`# ${p}`)), columns.map((c) => csvCell(c.label)).join(',')];
  for (const r of rows) lines.push(columns.map((c) => csvCell(r[c.key])).join(','));
  return `${lines.join('\r\n')}\r\n`;
}

export interface ReportEnvelope {
  content: JsonValue;
  contentSha256: string;
  runtime: { generatedAt: string; generator: string; userAgentClass: string };
}

export class ReportTooLarge extends Error {}

/** JSON-safe projection: drops undefined, rejects non-finite numbers by stringifying them. */
export function toJsonValue(v: unknown): JsonValue {
  if (v === null || v === undefined) return null;
  if (typeof v === 'number') return Number.isFinite(v) ? v : String(v);
  if (typeof v === 'string' || typeof v === 'boolean') return v;
  if (Array.isArray(v)) return v.map(toJsonValue);
  if (typeof v === 'object') {
    const o: { [k: string]: JsonValue } = {};
    for (const [k, x] of Object.entries(v as Record<string, unknown>)) if (x !== undefined) o[k] = toJsonValue(x);
    return o;
  }
  return String(v);
}

export async function buildReport(content: unknown, now: () => Date = () => new Date()): Promise<{ envelope: ReportEnvelope; text: string }> {
  const c = toJsonValue({ disclaimer: REPORT_DISCLAIMER, ...(content as object) });
  const canonical = canonicalizeValue(c);
  const contentSha256 = bytesToHex(await sha256(utf8(canonical)));
  const envelope: ReportEnvelope = {
    content: c,
    contentSha256,
    runtime: { generatedAt: now().toISOString(), generator: 'veritrace-frontend-prototype A04 (local)', userAgentClass: typeof navigator === 'undefined' ? 'non-browser' : 'browser' },
  };
  const text = `${JSON.stringify(envelope, null, 2)}\n`;
  if (utf8(text).length > MAX_REPORT_BYTES) throw new ReportTooLarge(`report exceeds ${MAX_REPORT_BYTES} bytes; narrow the selection`);
  return { envelope, text };
}

/** Trigger a local file download (Blob URL, revoked immediately after use). No network request. */
export function downloadText(filename: string, mime: string, text: string): void {
  if (utf8(text).length > MAX_REPORT_BYTES) throw new ReportTooLarge(`file exceeds ${MAX_REPORT_BYTES} bytes`);
  const safe = filename.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 100);
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const a = document.createElement('a');
  a.href = url;
  a.download = safe;
  a.rel = 'noopener';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}
