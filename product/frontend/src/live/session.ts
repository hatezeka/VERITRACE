/**
 * Live session store (F03 §24). Framework-free so it can be unit tested without a DOM.
 *
 * - Login uses the product identity system (POST /api/v1/auth/login). No competing auth backend.
 * - The opaque bearer token is held in memory only (no localStorage/sessionStorage/cookie/URL). A page
 *   reload therefore requires signing in again; this is deliberate (no insecure token persistence).
 * - Expiry: a timer moves the session to EXPIRED at `expires_at`; any 401 moves it to EXPIRED as well
 *   (expired or revoked server-side). Both paths clear every tenant-scoped cache.
 * - Every session change bumps `epoch`; the cache is keyed by epoch, so data from a previous principal or
 *   tenant can never be served to the next one, even by an in-flight request that resolves late.
 * - Visible navigation is derived from the server-issued `operations` list. It is a presentation aid
 *   only; the server authorizes every request again.
 */
import { ApiClient, ApiError } from './api/client';
import { createEndpoints, type Endpoints } from './api/endpoints';
import type { Principal } from './api/schemas';

export type SessionStatus = 'SIGNED_OUT' | 'SIGNING_IN' | 'ACTIVE' | 'EXPIRED' | 'SIGNED_OUT_BY_USER';

export interface SessionState {
  status: SessionStatus;
  principal: Principal | null;
  expiresAt: string | null;
  epoch: number;
  /** Why the session ended, shown on the sign-in screen. Never contains token material. */
  notice: string | null;
}

type Listener = (s: SessionState) => void;

/** Small tenant/epoch-scoped cache for read responses. */
export class ScopedCache {
  #epoch = 0;
  #map = new Map<string, { at: number; value: unknown }>();
  constructor(private readonly ttlMs = 15_000) {}
  setEpoch(epoch: number) {
    if (epoch !== this.#epoch) { this.#epoch = epoch; this.#map.clear(); }
  }
  get epoch() { return this.#epoch; }
  get size() { return this.#map.size; }
  get<T>(epoch: number, key: string, now = Date.now()): T | undefined {
    if (epoch !== this.#epoch) return undefined;
    const hit = this.#map.get(key);
    if (!hit || now - hit.at > this.ttlMs) return undefined;
    return hit.value as T;
  }
  set(epoch: number, key: string, value: unknown, now = Date.now()) {
    if (epoch !== this.#epoch) return; // late response from a previous session: dropped
    this.#map.set(key, { at: now, value });
  }
  invalidate(prefix: string) {
    for (const k of [...this.#map.keys()]) if (k.startsWith(prefix)) this.#map.delete(k);
  }
  clear() { this.#map.clear(); }
}

export class SessionStore {
  readonly api: ApiClient;
  readonly endpoints: Endpoints;
  readonly cache = new ScopedCache();
  #state: SessionState = { status: 'SIGNED_OUT', principal: null, expiresAt: null, epoch: 0, notice: null };
  #listeners = new Set<Listener>();
  #timer: ReturnType<typeof setTimeout> | null = null;
  #controllers = new Set<AbortController>();

  constructor(api = new ApiClient(), private readonly now: () => number = () => Date.now()) {
    this.api = api;
    this.endpoints = createEndpoints(api);
    api.onUnauthenticated(() => this.expire('Your session expired or was revoked. Sign in again.'));
  }

  get state(): SessionState { return this.#state; }

  subscribe(fn: Listener): () => void {
    this.#listeners.add(fn);
    return () => this.#listeners.delete(fn);
  }

  private set(next: Partial<SessionState>) {
    this.#state = { ...this.#state, ...next };
    this.cache.setEpoch(this.#state.epoch);
    for (const l of this.#listeners) l(this.#state);
  }

  /** AbortController tied to the current session: aborted on logout/expiry. */
  controller(): AbortController {
    const c = new AbortController();
    this.#controllers.add(c);
    c.signal.addEventListener('abort', () => this.#controllers.delete(c), { once: true });
    return c;
  }

  can(operation: string): boolean {
    return this.#state.status === 'ACTIVE' && !!this.#state.principal?.operations.includes(operation);
  }

  async login(tenant: string, username: string, password: string): Promise<void> {
    this.teardown();
    this.set({ status: 'SIGNING_IN', principal: null, expiresAt: null, notice: null, epoch: this.#state.epoch + 1 });
    try {
      const res = await this.endpoints.login(tenant.trim(), username.trim(), password);
      if (res.token_type.toLowerCase() !== 'bearer') throw new ApiError('MALFORMED_RESPONSE', 'Unsupported token type.');
      const expires = Date.parse(res.expires_at.replace(' ', 'T'));
      if (!(expires > this.now())) throw new ApiError('MALFORMED_RESPONSE', 'The issued session is already expired.');
      this.api.setToken(res.token);
      this.set({ status: 'ACTIVE', principal: res.principal, expiresAt: res.expires_at, epoch: this.#state.epoch + 1, notice: null });
      this.#timer = setTimeout(() => this.expire('Your session reached its expiry time. Sign in again.'), Math.min(expires - this.now(), 2 ** 31 - 1));
    } catch (e) {
      this.api.setToken(null);
      const msg = e instanceof ApiError && e.kind === 'UNAUTHENTICATED'
        ? 'Sign-in failed. Check the tenant, username and password.'
        : e instanceof ApiError ? e.message : 'Sign-in failed.';
      this.set({ status: 'SIGNED_OUT', principal: null, expiresAt: null, epoch: this.#state.epoch + 1, notice: msg });
      throw e;
    }
  }

  /** Re-reads the principal (for example after a role change). A 401 expires the session. */
  async refresh(): Promise<void> {
    if (this.#state.status !== 'ACTIVE') return;
    const p = await this.endpoints.me();
    if (p.tenant !== this.#state.principal?.tenant || p.principal_id !== this.#state.principal?.principal_id) {
      this.expire('The session context changed. Sign in again.');
      return;
    }
    this.set({ principal: p });
  }

  async logout(): Promise<void> {
    const had = this.api.hasToken();
    try {
      if (had) await this.endpoints.logout();
    } catch {
      /* server-side revocation failure is reported by the next request; local state is cleared regardless */
    } finally {
      this.teardown();
      this.set({ status: 'SIGNED_OUT_BY_USER', principal: null, expiresAt: null, epoch: this.#state.epoch + 1, notice: 'You signed out. Cached data for the previous session was cleared.' });
    }
  }

  expire(notice: string): void {
    if (this.#state.status !== 'ACTIVE') return;
    this.teardown();
    this.set({ status: 'EXPIRED', principal: null, expiresAt: null, epoch: this.#state.epoch + 1, notice });
  }

  private teardown() {
    if (this.#timer) clearTimeout(this.#timer);
    this.#timer = null;
    for (const c of [...this.#controllers]) c.abort();
    this.#controllers.clear();
    this.api.setToken(null);
    this.cache.clear();
  }
}
