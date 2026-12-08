/**
 * Shared live-console building blocks (F03). Reuses the A01–A04 design system; adds only what the live
 * integration needs: session context, an epoch-scoped data hook with cancellation, typed error states,
 * integration banners and safe binary handling.
 */
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, useSyncExternalStore, type ReactNode } from 'react';
import { Copy, Database, FlaskConical, ShieldAlert } from 'lucide-react';
import { ApiError } from '../api/client';
import type { SessionState, SessionStore } from '../session';
import { INTEGRATION_LABEL, type Integration, type SectionInventory } from '../domain/inventory';
import type { Headline } from '../domain/assurance';
import { meaning, type Vocabulary } from '../domain/vocabulary';
import { DeniedState, EmptyState, ErrorState, Skeleton, UnavailableState } from '../../components/ui/States';
import { Alert } from '../../components/ui/Alert';
import { TonePill } from '../../components/forensic/Forensic';
import { Button } from '../../components/ui/Button';
import { cn } from '../../components/ui/cn';

// ------------------------------------------------------------------ session context
const Ctx = createContext<SessionStore | null>(null);
export const SessionProvider = ({ store, children }: { store: SessionStore; children: ReactNode }) => <Ctx.Provider value={store}>{children}</Ctx.Provider>;

export function useStore(): SessionStore {
  const s = useContext(Ctx);
  if (!s) throw new Error('SessionProvider missing');
  return s;
}

export function useSession(): SessionState {
  const store = useStore();
  return useSyncExternalStore((cb) => store.subscribe(cb), () => store.state, () => store.state);
}

// ------------------------------------------------------------------ data hook
export type Load<T> =
  | { status: 'loading' }
  | { status: 'ok'; data: T; fetchedAt: number }
  | { status: 'error'; error: ApiError };

/**
 * Loads `key` with `fetcher`, cached per session epoch. A response that resolves after the session changed
 * is discarded (it can never render under another principal or tenant). Unmount aborts the request.
 */
export function useLive<T>(key: string | null, fetcher: (signal: AbortSignal) => Promise<T>, opts: { cache?: boolean } = {}): Load<T> & { reload: () => void } {
  const store = useStore();
  const session = useSession();
  const [nonce, setNonce] = useState(0);
  const [state, setState] = useState<Load<T>>({ status: 'loading' });
  const fetcherRef = useRef(fetcher);
  const loadedKey = useRef<string | null>(null);
  fetcherRef.current = fetcher;
  const useCache = opts.cache !== false;

  useEffect(() => {
    if (!key || session.status !== 'ACTIVE') return;
    const epoch = session.epoch;
    const cached = useCache && nonce === 0 ? store.cache.get<T>(epoch, key) : undefined;
    if (cached !== undefined) {
      loadedKey.current = `${epoch}:${key}`;
      setState({ status: 'ok', data: cached, fetchedAt: Date.now() });
      return;
    }
    const c = store.controller();
    // Same key reloading (nonce > 0): keep showing the current data until the refresh resolves, so
    // results held by child components survive. A different key or session always starts from loading.
    const sameKey = loadedKey.current === `${epoch}:${key}`;
    if (!(sameKey && nonce > 0)) setState({ status: 'loading' });
    fetcherRef.current(c.signal).then(
      (data) => {
        if (c.signal.aborted || store.state.epoch !== epoch) return;
        store.cache.set(epoch, key, data);
        loadedKey.current = `${epoch}:${key}`;
        setState({ status: 'ok', data, fetchedAt: Date.now() });
      },
      (e: unknown) => {
        if (c.signal.aborted || store.state.epoch !== epoch) return;
        const err = e instanceof ApiError ? e : new ApiError('SERVER_ERROR', 'The view could not be loaded.');
        if (err.kind !== 'ABORTED') setState({ status: 'error', error: err });
      },
    );
    return () => c.abort();
  }, [key, nonce, session.epoch, session.status, store, useCache]);

  const reload = useCallback(() => {
    if (key) store.cache.invalidate(key);
    setNonce((n) => n + 1);
  }, [key, store]);
  return useMemo(() => ({ ...state, reload }), [state, reload]);
}

// ------------------------------------------------------------------ states
export function LiveError({ error, onRetry, what, uniformDenial = false }: { error: ApiError; onRetry?: () => void; what: string; uniformDenial?: boolean }) {
  // MEC05 views (C8): 403 and 404 are presented identically, for hidden, foreign, missing and malformed ids alike.
  if (uniformDenial && (error.kind === 'FORBIDDEN' || error.kind === 'NOT_VISIBLE')) {
    return <div data-testid="denied-or-not-found"><DeniedState title="Denied or not found">{what} is not available to you: the server refused the request, or it does not exist or is not visible in your tenant. These cases are not distinguished.</DeniedState></div>;
  }
  switch (error.kind) {
    case 'FORBIDDEN':
      return <DeniedState title="Not authorized for your role">The server refused this view for your current role ({error.serverCode ?? 'FORBIDDEN'}). Authorization is decided by the server.</DeniedState>;
    case 'NOT_VISIBLE':
      return <DeniedState title="Not found in your tenant">{what} does not exist or is not visible in your current tenant.</DeniedState>;
    case 'UNAVAILABLE':
      return <UnavailableState dependency="VERITRACE product API" onRetry={onRetry}>The product service did not respond. No cached or substitute data is shown.</UnavailableState>;
    case 'MALFORMED_RESPONSE':
      return <ErrorState title="Response rejected" message={error.message} correlationId={error.correlationId ?? undefined} onRetry={onRetry} />;
    default:
      return <ErrorState title={`${what} could not be loaded`} message={error.message} correlationId={error.correlationId ?? undefined} onRetry={onRetry} />;
  }
}

export function LiveView<T>({ load, what, children, empty, lines = 4, uniformDenial = false }: { load: Load<T> & { reload: () => void }; what: string; children: (data: T) => ReactNode; empty?: (data: T) => boolean; lines?: number; uniformDenial?: boolean }) {
  if (load.status === 'loading') return <Skeleton lines={lines} label={`Loading ${what}`} />;
  if (load.status === 'error') return <LiveError error={load.error} onRetry={load.reload} what={what} uniformDenial={uniformDenial} />;
  if (empty?.(load.data)) return <EmptyState title={`No ${what} in your current tenant`} />;
  return <>{children(load.data)}</>;
}

// ------------------------------------------------------------------ status rendering
export function Badge({ vocab, value, context }: { vocab: Vocabulary; value: string | null | undefined; context?: string }) {
  const mm = meaning(vocab, value);
  return (
    <span title={mm.description} className="inline-flex">
      <TonePill tone={mm.tone} label={mm.label} context={context} testValue={mm.code} />
    </span>
  );
}

export function HeadlinePill({ h, context }: { h: Headline; context?: string }) {
  return (
    <span className="inline-flex flex-col gap-0.5" title={h.description} data-assurance-class={h.cls}>
      <TonePill tone={h.tone} label={h.label} context={context} testValue={h.code} />
      {h.inconsistency && <span className="text-[11px] text-st-uncertain" role="note">Server fields disagree: {h.inconsistency}</span>}
    </span>
  );
}

/** Integration status of a section (engineering inventory, never a verification outcome). */
export function IntegrationBanner({ inv }: { inv: SectionInventory }) {
  const tone: Record<Integration, 'info' | 'warning' | 'error'> = {
    LIVE_GENUINE: 'info', LIVE_LABORATORY: 'info', PARTIALLY_INTEGRATED: 'warning', CONTROLLED_FIXTURE: 'warning', BACKEND_UNAVAILABLE: 'warning', NOT_IMPLEMENTED: 'error',
  };
  return (
    <div data-integration={inv.integration}>
      <Alert tone={tone[inv.integration]} title={`Integration: ${INTEGRATION_LABEL[inv.integration]} · ${inv.id}`}>
        <p>{inv.limitation}</p>
        {inv.capabilities.some((c) => c.status !== 'CONNECTED') && (
          <ul className="mt-1 list-disc pl-5 text-[12px]">
            {inv.capabilities.filter((c) => c.status !== 'CONNECTED').map((c) => (
              <li key={c.id}><span className="font-mono">{c.id}</span> {c.status === 'PARTIAL' ? 'partial' : 'not available'}: {c.note}</li>
            ))}
          </ul>
        )}
      </Alert>
    </div>
  );
}

/** Upstream banner: says plainly whether results come from the TEST DOUBLE or the genuine laboratory. */
export function UpstreamNotice({ kinds }: { kinds: ReadonlySet<string> }) {
  if (kinds.size === 0) return null;
  const doubleSeen = kinds.has('TEST_DOUBLE');
  const undeclared = kinds.has('UNDECLARED');
  return (
    <div data-testid="upstream-notice">
      <Alert tone={doubleSeen || undeclared ? 'warning' : 'info'} title={doubleSeen ? 'TEST DOUBLE results present' : 'Upstream kind'}>
        <span className="inline-flex items-center gap-1.5">
          <FlaskConical aria-hidden="true" size={14} />
          {doubleSeen
            ? 'Some results on this page were produced against the labelled Registry/RPC test double. They demonstrate product logic only and are not genuine Compellio or blockchain evidence.'
            : `Results on this page declare upstream: ${[...kinds].join(', ')}. Laboratory results are not production finality.`}
        </span>
      </Alert>
    </div>
  );
}

export function SectionHeader({ inv, children }: { inv: SectionInventory; children?: ReactNode }) {
  return (
    <header className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <h1 id="page-title" tabIndex={-1} className="text-xl font-semibold text-ink-1 outline-none">{inv.name}</h1>
        <span className="rounded border border-line px-1.5 py-0.5 font-mono text-[11px] text-ink-3">{inv.id}</span>
        <span className="inline-flex items-center gap-1 rounded border border-line px-1.5 py-0.5 text-[11px] text-ink-2"><Database aria-hidden="true" size={12} /> Live product API</span>
      </div>
      {children}
      <IntegrationBanner inv={inv} />
    </header>
  );
}

// ------------------------------------------------------------------ values
export function Mono({ value, short = false, label }: { value: string | null | undefined; short?: boolean; label?: string }) {
  const [copied, setCopied] = useState(false);
  if (!value) return <span className="text-ink-3">—</span>;
  const shown = short && value.length > 20 ? `${value.slice(0, 10)}…${value.slice(-8)}` : value;
  return (
    <span className="inline-flex max-w-full items-center gap-1">
      <span className="min-w-0 break-all font-mono text-[12px] text-ink-1" title={value}>{shown}</span>
      <button
        type="button"
        className="shrink-0 rounded p-0.5 text-ink-3 hover:text-ink-1 focus-visible:outline focus-visible:outline-2 focus-visible:outline-[var(--focus)]"
        aria-label={`Copy ${label ?? 'value'}`}
        onClick={() => { void navigator.clipboard?.writeText(value).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1200); }, () => undefined); }}
      >
        <Copy aria-hidden="true" size={12} />
      </button>
      {copied && <span role="status" className="text-[11px] text-ink-3">Copied</span>}
    </span>
  );
}

export function fmtTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso.replace(' ', 'T'));
  return Number.isNaN(d.getTime()) ? iso : `${d.toISOString().replace('T', ' ').slice(0, 19)} UTC`;
}

export function fmtBytes(n: number | null | undefined): string {
  if (n === null || n === undefined) return '—';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / 1024 / 1024).toFixed(2)} MiB`;
}

export function Dl({ children, cols = 2 }: { children: ReactNode; cols?: 1 | 2 | 3 }) {
  return <dl className={cn('grid gap-x-6 gap-y-2 text-[13px]', cols === 1 ? 'grid-cols-1' : cols === 2 ? 'grid-cols-1 sm:grid-cols-2' : 'grid-cols-1 sm:grid-cols-3')}>{children}</dl>;
}

// ------------------------------------------------------------------ safe binary handling
async function sha256(blob: Blob): Promise<string> {
  const d = await crypto.subtle.digest('SHA-256', await blob.arrayBuffer());
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export type SaveOutcome = { ok: true; sha256: string; declared: string | null } | { ok: false; reason: string; sha256: string; declared: string | null };

/**
 * Offers bytes as a file download only. The bytes are never rendered, previewed or executed: the Blob is
 * re-typed as application/octet-stream and saved through a download link. The SHA-256 is recomputed in the
 * browser; when the server declared a digest and it differs, nothing is offered.
 */
export async function saveVerified(blob: Blob, declared: string | null, filename: string, expected?: string | null): Promise<SaveOutcome> {
  const digest = await sha256(blob);
  const mismatch = (declared && declared !== digest) || (expected && expected !== digest);
  if (mismatch) return { ok: false, reason: `SHA-256 mismatch: computed ${digest}, expected ${expected ?? declared}. The file was not offered.`, sha256: digest, declared };
  const url = URL.createObjectURL(new Blob([blob], { type: 'application/octet-stream' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 120);
  a.rel = 'noopener';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
  return { ok: true, sha256: digest, declared };
}

export function ActionResult({ result }: { result: { tone: 'success' | 'error' | 'warning' | 'info'; title: string; body: ReactNode } | null }) {
  if (!result) return null;
  return <Alert tone={result.tone} title={result.title} live="status">{result.body}</Alert>;
}

export function errorText(e: unknown): string {
  if (e instanceof ApiError) return `${e.message}${e.serverCode ? ` (${e.serverCode})` : ''}${e.correlationId ? ` · correlation ${e.correlationId}` : ''}`;
  return 'The operation could not be completed.';
}

export function NoAccess({ operation }: { operation: string }) {
  return (
    <p className="inline-flex items-center gap-1 text-[12px] text-ink-3"><ShieldAlert aria-hidden="true" size={13} /> Requires the <span className="font-mono">{operation}</span> operation, which your role does not hold.</p>
  );
}

export { Button };
