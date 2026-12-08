/**
 * Versioned client for the product API (`/api/v1`). F03.
 *
 * Rules enforced here (P33 / F03 §25–§26):
 * - The bearer token lives only in this object's memory. It is never written to a URL, storage, a log
 *   or an error message. Requests use same-origin relative URLs, `credentials: 'omit'` and
 *   `referrerPolicy: 'no-referrer'`.
 * - Every JSON response is decoded with a declared contract before it is returned (`decode`). A body that
 *   does not match is a MALFORMED_RESPONSE; there is no partial result and no fallback data.
 * - Only idempotent reads (GET) are retried, at most twice, and only after a network failure or a 502/
 *   503/504. State-changing requests are never retried automatically, because their outcome may be
 *   ambiguous; the caller is told the outcome is UNKNOWN instead.
 * - Every request accepts an AbortSignal; aborted requests resolve to an ABORTED error the UI ignores.
 * - 401 notifies the session owner (expired or revoked session) exactly once per token.
 */
import { DecodeError, decode, type Decoder } from './decode';
import { ErrorBody } from './schemas';

export const API_VERSION = 'v1';
export const API_BASE = `/api/${API_VERSION}`;

export type ApiErrorKind =
  | 'UNAUTHENTICATED' // 401: no, expired or revoked session
  | 'FORBIDDEN' // 403: authenticated, operation not granted
  | 'NOT_VISIBLE' // 404: absent or not visible in this tenant (deliberately indistinguishable)
  | 'CONFLICT' // 409: replay/state conflict
  | 'PAYLOAD_TOO_LARGE' // 413
  | 'BAD_REQUEST' // 400
  | 'REJECTED' // 422: well-formed but refused by a domain rule (MEC05 PROVENANCE_REJECTED carries reason and witness)
  | 'UNAVAILABLE' // 502/503/504 or network failure
  | 'SERVER_ERROR' // other 5xx
  | 'MALFORMED_RESPONSE' // response did not match the declared contract
  | 'OUTCOME_UNKNOWN' // a state-changing request failed in transit; the server may or may not have acted
  | 'ABORTED';

export class ApiError extends Error {
  constructor(
    readonly kind: ApiErrorKind,
    message: string,
    readonly status: number | null = null,
    readonly serverCode: string | null = null,
    readonly correlationId: string | null = null,
    readonly detail: Readonly<Record<string, unknown>> | null = null,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

export function kindForStatus(status: number): ApiErrorKind {
  if (status === 401) return 'UNAUTHENTICATED';
  if (status === 403) return 'FORBIDDEN';
  if (status === 404) return 'NOT_VISIBLE';
  if (status === 409) return 'CONFLICT';
  if (status === 413) return 'PAYLOAD_TOO_LARGE';
  if (status === 400) return 'BAD_REQUEST';
  if (status === 422) return 'REJECTED';
  if (status === 502 || status === 503 || status === 504) return 'UNAVAILABLE';
  return 'SERVER_ERROR';
}

const SAFE_MESSAGE: Record<ApiErrorKind, string> = {
  UNAUTHENTICATED: 'Your session is not valid. Sign in again.',
  FORBIDDEN: 'Your role is not authorized for this operation.',
  NOT_VISIBLE: 'The resource was not found in your current tenant.',
  CONFLICT: 'The request conflicts with the current state.',
  PAYLOAD_TOO_LARGE: 'The submission exceeds the permitted size.',
  BAD_REQUEST: 'The request was rejected as invalid.',
  REJECTED: 'The request was refused by a validation rule. Nothing was recorded.',
  UNAVAILABLE: 'The product service is unavailable.',
  SERVER_ERROR: 'The operation could not be completed.',
  MALFORMED_RESPONSE: 'The service returned a response that does not match the expected contract. Nothing from it is shown.',
  OUTCOME_UNKNOWN: 'The request failed in transit. The server may or may not have completed it; check the current state before retrying.',
  ABORTED: 'The request was cancelled.',
};

/** Builds an ApiError from a non-2xx response without ever trusting the body beyond the error contract. */
async function errorFrom(res: Response): Promise<ApiError> {
  const kind = kindForStatus(res.status);
  let serverCode: string | null = null;
  let message = SAFE_MESSAGE[kind];
  let correlationId = res.headers.get('x-correlation-id');
  let detail: Record<string, unknown> | null = null;
  try {
    const body = decode(ErrorBody, await res.json());
    serverCode = body.error.code;
    if (body.error.message.length <= 300) message = body.error.message;
    correlationId = body.error.correlation_id ?? correlationId;
    detail = body.error.detail;
  } catch {
    /* non-contract error body: keep the safe generic message */
  }
  return new ApiError(kind, message, res.status, serverCode, correlationId, detail);
}

export interface RequestOptions {
  signal?: AbortSignal;
  /** Extra headers (for example Idempotency-Key). Authorization is always set by the client. */
  headers?: Record<string, string>;
  query?: Record<string, string | undefined>;
}

export type Fetcher = (input: string, init: RequestInit) => Promise<Response>;

const RETRY_STATUSES = new Set([502, 503, 504]);
const sleep = (ms: number, signal?: AbortSignal) =>
  new Promise<void>((resolve, reject) => {
    const t = setTimeout(resolve, ms);
    signal?.addEventListener('abort', () => { clearTimeout(t); reject(new ApiError('ABORTED', SAFE_MESSAGE.ABORTED)); }, { once: true });
  });

export class ApiClient {
  #token: string | null = null;
  #onUnauthenticated: (() => void) | null = null;
  #notifiedFor: string | null = null;
  readonly maxGetRetries: number;

  constructor(private readonly fetcher: Fetcher = (i, init) => fetch(i, init), opts: { maxGetRetries?: number; retryDelayMs?: number } = {}) {
    this.maxGetRetries = Math.min(Math.max(opts.maxGetRetries ?? 2, 0), 2);
    this.retryDelayMs = opts.retryDelayMs ?? 300;
  }

  private readonly retryDelayMs: number;

  setToken(token: string | null): void {
    this.#token = token;
    this.#notifiedFor = null;
  }

  hasToken(): boolean {
    return this.#token !== null;
  }

  onUnauthenticated(cb: (() => void) | null): void {
    this.#onUnauthenticated = cb;
  }

  url(path: string, query?: Record<string, string | undefined>): string {
    if (!path.startsWith('/') || path.includes('//') || path.includes('..')) throw new Error('invalid API path');
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(query ?? {})) if (v !== undefined && v !== '') qs.set(k, v);
    const q = qs.toString();
    return `${API_BASE}${path}${q ? `?${q}` : ''}`;
  }

  headers(extra?: Record<string, string>, json = false): Headers {
    const h = new Headers();
    h.set('Accept', 'application/json');
    if (json) h.set('Content-Type', 'application/json');
    for (const [k, v] of Object.entries(extra ?? {})) {
      if (k.toLowerCase() === 'authorization') continue;
      h.set(k, v);
    }
    if (this.#token) h.set('Authorization', `Bearer ${this.#token}`);
    return h;
  }

  private notifyUnauthenticated(): void {
    if (this.#token && this.#notifiedFor !== this.#token) {
      this.#notifiedFor = this.#token;
      this.#onUnauthenticated?.();
    }
  }

  private async send(method: string, path: string, body: BodyInit | undefined, opts: RequestOptions, json: boolean): Promise<Response> {
    const idempotent = method === 'GET' || method === 'HEAD';
    const attempts = idempotent ? 1 + this.maxGetRetries : 1;
    let lastError: ApiError | null = null;
    for (let i = 0; i < attempts; i++) {
      if (opts.signal?.aborted) throw new ApiError('ABORTED', SAFE_MESSAGE.ABORTED);
      let res: Response;
      try {
        res = await this.fetcher(this.url(path, opts.query), {
          method, body, headers: this.headers(opts.headers, json), signal: opts.signal,
          credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer', redirect: 'error',
        });
      } catch (e) {
        if (opts.signal?.aborted || (e instanceof DOMException && e.name === 'AbortError')) throw new ApiError('ABORTED', SAFE_MESSAGE.ABORTED);
        lastError = idempotent ? new ApiError('UNAVAILABLE', SAFE_MESSAGE.UNAVAILABLE) : new ApiError('OUTCOME_UNKNOWN', SAFE_MESSAGE.OUTCOME_UNKNOWN);
        if (!idempotent) throw lastError;
        if (i + 1 < attempts) await sleep(this.retryDelayMs * (i + 1), opts.signal);
        continue;
      }
      if (res.ok) return res;
      if (idempotent && RETRY_STATUSES.has(res.status) && i + 1 < attempts) {
        lastError = await errorFrom(res);
        await sleep(this.retryDelayMs * (i + 1), opts.signal);
        continue;
      }
      const err = await errorFrom(res);
      if (err.kind === 'UNAUTHENTICATED') this.notifyUnauthenticated();
      throw err;
    }
    throw lastError ?? new ApiError('UNAVAILABLE', SAFE_MESSAGE.UNAVAILABLE);
  }

  private async parse<T>(res: Response, decoder: Decoder<T>): Promise<T> {
    let raw: unknown;
    try {
      raw = await res.json();
    } catch {
      throw new ApiError('MALFORMED_RESPONSE', SAFE_MESSAGE.MALFORMED_RESPONSE, res.status, null, res.headers.get('x-correlation-id'));
    }
    try {
      return decode(decoder, raw);
    } catch (e) {
      const where = e instanceof DecodeError ? ` (${e.path || 'root'}: expected ${e.expected})` : '';
      throw new ApiError('MALFORMED_RESPONSE', SAFE_MESSAGE.MALFORMED_RESPONSE + where, res.status, null, res.headers.get('x-correlation-id'));
    }
  }

  async get<T>(path: string, decoder: Decoder<T>, opts: RequestOptions = {}): Promise<T> {
    return this.parse(await this.send('GET', path, undefined, opts, false), decoder);
  }

  /**
   * GET that returns both the decoded value and the body exactly as received. Used only where the user downloads
   * the server's document (for example a forensic export); the decoded value is what the UI renders.
   */
  async getWithRaw<T>(path: string, decoder: Decoder<T>, opts: RequestOptions = {}): Promise<{ data: T; raw: unknown }> {
    const res = await this.send('GET', path, undefined, opts, false);
    let raw: unknown;
    try {
      raw = await res.json();
    } catch {
      throw new ApiError('MALFORMED_RESPONSE', SAFE_MESSAGE.MALFORMED_RESPONSE, res.status, null, res.headers.get('x-correlation-id'));
    }
    try {
      return { data: decode(decoder, raw), raw };
    } catch (e) {
      const where = e instanceof DecodeError ? ` (${e.path || 'root'}: expected ${e.expected})` : '';
      throw new ApiError('MALFORMED_RESPONSE', SAFE_MESSAGE.MALFORMED_RESPONSE + where, res.status, null, res.headers.get('x-correlation-id'));
    }
  }

  async post<T>(path: string, body: unknown, decoder: Decoder<T>, opts: RequestOptions = {}): Promise<{ status: number; data: T }> {
    const res = await this.send('POST', path, body === undefined ? undefined : JSON.stringify(body), opts, body !== undefined);
    return { status: res.status, data: await this.parse(res, decoder) };
  }

  /** POST with no response body expected (204). */
  async postEmpty(path: string, opts: RequestOptions = {}): Promise<number> {
    return (await this.send('POST', path, undefined, opts, false)).status;
  }

  /**
   * Binary download as a Blob (never rendered or executed). Returns the server-declared SHA-256 so the
   * caller can verify the bytes before offering them.
   */
  async download(path: string, opts: RequestOptions = {}): Promise<{ blob: Blob; declaredSha256: string | null }> {
    const res = await this.send('GET', path, undefined, opts, false);
    const declared = res.headers.get('x-content-sha256');
    return { blob: await res.blob(), declaredSha256: declared && /^[0-9a-f]{64}$/.test(declared) ? declared : null };
  }

  /**
   * Streamed evidence upload with progress (XMLHttpRequest, because fetch has no upload progress).
   * Never retried: a transport failure yields OUTCOME_UNKNOWN and the caller re-checks by idempotency key.
   */
  upload<T>(path: string, file: Blob, decoder: Decoder<T>, opts: RequestOptions & { onProgress?: (sent: number, total: number) => void; contentType?: string }): Promise<{ status: number; data: T }> {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('POST', this.url(path, opts.query));
      this.headers(opts.headers).forEach((v, k) => xhr.setRequestHeader(k, v));
      xhr.setRequestHeader('Content-Type', opts.contentType || 'application/octet-stream');
      xhr.responseType = 'text';
      xhr.upload.onprogress = (e) => opts.onProgress?.(e.loaded, e.lengthComputable ? e.total : file.size);
      const abort = () => xhr.abort();
      opts.signal?.addEventListener('abort', abort, { once: true });
      xhr.onabort = () => reject(new ApiError('ABORTED', SAFE_MESSAGE.ABORTED));
      xhr.onerror = () => reject(new ApiError('OUTCOME_UNKNOWN', SAFE_MESSAGE.OUTCOME_UNKNOWN));
      xhr.onload = async () => {
        opts.signal?.removeEventListener('abort', abort);
        const res = new Response(xhr.responseText || null, { status: xhr.status, headers: { 'x-correlation-id': xhr.getResponseHeader('x-correlation-id') ?? '' } });
        if (!res.ok) {
          const err = await errorFrom(res);
          if (err.kind === 'UNAUTHENTICATED') this.notifyUnauthenticated();
          return reject(err);
        }
        try { resolve({ status: xhr.status, data: await this.parse(res, decoder) }); } catch (e) { reject(e); }
      };
      xhr.send(file);
    });
  }
}
