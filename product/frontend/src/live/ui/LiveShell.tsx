import { Suspense, lazy, useEffect, useRef, useState, type ComponentType } from 'react';
import { Building2, LogOut, Menu, ShieldCheck, Unplug, X } from 'lucide-react';
import { useRoute, href } from '../../app/router';
import { SECTIONS, SECTION_GROUPS } from '../../app/sections';
import { INVENTORY, INTEGRATION_LABEL, inventoryFor, type SectionInventory } from '../domain/inventory';
import { useSession, useStore } from './core';
import { cn } from '../../components/ui/cn';
import { Skeleton } from '../../components/ui/States';
import { ErrorBoundary } from '../../app/ErrorBoundary';
import { UnconnectedSection } from '../sections/UnconnectedSection';
import { NotAuthorized } from '../sections/NotAuthorized';

const CommandLive = lazy(() => import('../sections/CommandLive').then((m) => ({ default: m.CommandLive })));
const EvidenceLive = lazy(() => import('../sections/EvidenceLive').then((m) => ({ default: m.EvidenceLive })));
const ProvenanceLive = lazy(() => import('../sections/ProvenanceLive').then((m) => ({ default: m.ProvenanceLive })));
const RegistryLive = lazy(() => import('../sections/RegistryLive').then((m) => ({ default: m.RegistryLive })));
const VerificationLive = lazy(() => import('../sections/VerificationLive').then((m) => ({ default: m.VerificationLive })));
const ReportsLive = lazy(() => import('../sections/ReportsLive').then((m) => ({ default: m.ReportsLive })));
const AuditLive = lazy(() => import('../sections/AuditLive').then((m) => ({ default: m.AuditLive })));
const UsersLive = lazy(() => import('../sections/UsersLive').then((m) => ({ default: m.UsersLive })));
const HealthLive = lazy(() => import('../sections/HealthLive').then((m) => ({ default: m.HealthLive })));
const CustodyLive = lazy(() => import('../sections/CustodyLive').then((m) => ({ default: m.CustodyLive })));
const IncidentsLive = lazy(() => import('../sections/IncidentsLive').then((m) => ({ default: m.IncidentsLive })));
const SocLive = lazy(() => import('../sections/SocLive').then((m) => ({ default: m.SocLive })));
const ThreatIntelLive = lazy(() => import('../sections/ThreatIntelLive').then((m) => ({ default: m.ThreatIntelLive })));

const VIEWS: Record<string, ComponentType<{ detail: string | null; params: URLSearchParams }>> = {
  command: CommandLive, 'evidence-vault': EvidenceLive, 'evidence-provenance': ProvenanceLive, registry: RegistryLive,
  'independent-verification': VerificationLive, reports: ReportsLive, audit: AuditLive, 'users-and-roles': UsersLive, 'system-health': HealthLive,
  'chain-of-custody': CustodyLive,
  'incident-management': IncidentsLive,
  soc: SocLive,
  'threat-intelligence': ThreatIntelLive,
};

/** A connected section is listed only when the principal holds one of its read operations (server-issued). */
export function visibleConnected(operations: readonly string[]): SectionInventory[] {
  return INVENTORY.filter((s) => s.visibleWith.length > 0 && s.visibleWith.some((op) => operations.includes(op)));
}

function Nav({ active, onNavigate }: { active: string; onNavigate?: () => void }) {
  const session = useSession();
  const ops = session.principal?.operations ?? [];
  const visible = new Set(visibleConnected(ops).map((s) => s.id));
  const unconnected = INVENTORY.filter((s) => s.visibleWith.length === 0);
  const item = (inv: SectionInventory) => {
    const def = SECTIONS.find((s) => s.id === inv.id)!;
    const Icon = def.icon;
    const isActive = inv.slug === active;
    return (
      <li key={inv.id}>
        <a href={href(inv.slug)} onClick={onNavigate} aria-current={isActive ? 'page' : undefined} data-section={inv.id} data-integration={inv.integration}
          className={cn('group flex items-center gap-2.5 rounded-md px-2 py-1.5 text-[13px]', isActive ? 'bg-accent/12 text-ink-1 shadow-[inset_2px_0_0_var(--accent)]' : 'text-ink-2 hover:bg-surface-3 hover:text-ink-1')}>
          <Icon aria-hidden="true" size={16} className={isActive ? 'text-accent' : 'text-ink-3 group-hover:text-ink-2'} />
          <span className="flex-1 truncate">{inv.name}</span>
          {inv.integration === 'LIVE_LABORATORY' || inv.integration === 'LIVE_GENUINE'
            ? <span className="rounded border border-st-info/50 px-1 text-[9.5px] font-semibold uppercase tracking-wide text-st-info">Live</span>
            : <span className="rounded border border-st-missing/50 px-1 text-[9.5px] font-semibold uppercase tracking-wide text-st-missing">Partial</span>}
          <span className="sr-only">{inv.id}, integration {INTEGRATION_LABEL[inv.integration]}</span>
        </a>
      </li>
    );
  };
  return (
    <nav aria-label="Dashboard sections" className="flex h-full flex-col">
      <a href={href('command')} onClick={onNavigate} className="flex items-center gap-2 border-b border-line px-4 py-3.5">
        <ShieldCheck aria-hidden="true" size={22} className="text-accent" />
        <span className="flex flex-col leading-tight">
          <span className="text-[15px] font-bold tracking-[0.14em] text-ink-1">VERITRACE</span>
          <span className="text-[10.5px] text-ink-3">Intelligence You Can Verify</span>
        </span>
      </a>
      <div className="flex-1 overflow-y-auto px-2 py-3">
        {SECTION_GROUPS.map((g) => {
          const list = INVENTORY.filter((s) => visible.has(s.id) && SECTIONS.find((d) => d.id === s.id)?.group === g);
          if (list.length === 0) return null;
          return (
            <div key={g} className="mb-3">
              <h2 className="px-2 pb-1 text-[10.5px] font-semibold uppercase tracking-[0.12em] text-ink-3">{g}</h2>
              <ul className="flex flex-col gap-px">{list.map(item)}</ul>
            </div>
          );
        })}
        <div className="mb-3" data-testid="nav-unconnected">
          <h2 className="px-2 pb-1 text-[10.5px] font-semibold uppercase tracking-[0.12em] text-ink-3">Not connected</h2>
          <ul className="flex flex-col gap-px">
            {unconnected.map((inv) => {
              const def = SECTIONS.find((s) => s.id === inv.id)!;
              const Icon = def.icon;
              const isActive = inv.slug === active;
              return (
                <li key={inv.id}>
                  <a href={href(inv.slug)} onClick={onNavigate} aria-current={isActive ? 'page' : undefined} data-section={inv.id} data-integration={inv.integration}
                    className={cn('flex items-center gap-2.5 rounded-md px-2 py-1.5 text-[13px]', isActive ? 'bg-surface-3 text-ink-1' : 'text-ink-3 hover:bg-surface-3 hover:text-ink-2')}>
                    <Icon aria-hidden="true" size={16} />
                    <span className="flex-1 truncate">{inv.name}</span>
                    <Unplug aria-hidden="true" size={12} />
                    <span className="sr-only">{inv.id}, backend unavailable</span>
                  </a>
                </li>
              );
            })}
          </ul>
        </div>
      </div>
      <p className="border-t border-line px-4 py-2.5 text-[10.5px] text-ink-3">Master Architecture V3.0 · P33 live console (F03.01) · MEC04.02 + MEC05 (mec05.v1) API</p>
    </nav>
  );
}

export function LiveShell() {
  const store = useStore();
  const session = useSession();
  const route = useRoute();
  const [navOpen, setNavOpen] = useState(false);
  const mainRef = useRef<HTMLElement>(null);
  const principal = session.principal!;
  const inv = INVENTORY.find((s) => s.slug === route.slug) ?? inventoryFor('DASH-01');

  const first = useRef(true);
  useEffect(() => {
    if (first.current) { first.current = false; return; }
    // Sections are lazy chunks: wait (bounded, ~2 s) until the new section's heading exists, then focus it.
    let tries = 0;
    let raf = 0;
    const tick = () => {
      const el = document.getElementById('page-title');
      if (el && el.textContent === inv.name) el.focus();
      else if (tries++ < 120) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [route.slug, route.detail, inv.name]);
  useEffect(() => { document.title = `${inv.name} — VERITRACE`; }, [inv]);
  useEffect(() => {
    if (!navOpen) return;
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setNavOpen(false);
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [navOpen]);

  const authorized = inv.visibleWith.length === 0 || inv.visibleWith.some((op) => principal.operations.includes(op));
  const View = VIEWS[inv.slug];
  let content;
  if (inv.visibleWith.length === 0 || !View) content = <UnconnectedSection inv={inv} />;
  else if (!authorized) content = <NotAuthorized inv={inv} />;
  else content = <View detail={route.detail} params={route.params} />;

  return (
    <div className="flex min-h-screen flex-col">
      <a href="#main" onClick={(e) => { e.preventDefault(); mainRef.current?.focus(); }}
        className="sr-only-focusable fixed left-2 top-2 z-[60] rounded bg-accent px-3 py-2 text-sm font-semibold text-accent-ink">Skip to main content</a>
      <div className="flex flex-1">
        <aside className="sticky top-0 hidden h-screen w-60 shrink-0 border-r border-line bg-surface-1 lg:block"><Nav active={inv.slug} /></aside>
        {navOpen && (
          <div className="fixed inset-0 z-50 flex lg:hidden" role="dialog" aria-modal="true" aria-label="Navigation">
            <div className="w-72 max-w-[85vw] border-r border-line bg-surface-1 shadow-2xl">
              <div className="flex justify-end p-2"><button type="button" onClick={() => setNavOpen(false)} className="rounded p-1.5 text-ink-2 hover:bg-surface-3" aria-label="Close navigation"><X aria-hidden="true" size={18} /></button></div>
              <Nav active={inv.slug} onNavigate={() => setNavOpen(false)} />
            </div>
            <button type="button" className="flex-1 bg-black/50" aria-label="Close navigation" onClick={() => setNavOpen(false)} />
          </div>
        )}
        <div className="flex min-w-0 flex-1 flex-col">
          <header className="sticky top-0 z-40 flex flex-wrap items-center gap-2 border-b border-line bg-surface-1/95 px-3 py-2 backdrop-blur">
            <button type="button" onClick={() => setNavOpen(true)} className="rounded p-1.5 text-ink-2 hover:bg-surface-3 lg:hidden" aria-label="Open navigation"><Menu aria-hidden="true" size={18} /></button>
            <nav aria-label="Breadcrumb" className="min-w-0 flex-1 text-[13px] text-ink-3">
              <ol className="flex items-center gap-1.5 truncate"><li><a href={href('command')} className="hover:text-ink-1">VERITRACE</a></li><li aria-hidden="true">/</li><li className="truncate text-ink-1" aria-current="page">{inv.name}{route.detail ? ` / ${route.detail.slice(0, 8)}…` : ''}</li></ol>
            </nav>
            <div className="flex items-center gap-2 text-[12px]" data-testid="session-context">
              <span className="inline-flex items-center gap-1 rounded border border-line px-1.5 py-0.5 text-ink-2" title="Tenant context (server-scoped)"><Building2 aria-hidden="true" size={12} /><span className="sr-only">Tenant: </span><span data-testid="tenant">{principal.tenant}</span></span>
              <span className="hidden text-ink-2 sm:inline" title={principal.roles.join(', ')}><span className="sr-only">Signed in as </span>{principal.display_name ?? principal.username}</span>
              <span className="hidden rounded border border-line px-1.5 py-0.5 font-mono text-[11px] text-ink-3 md:inline" data-testid="roles">{principal.roles.join(' · ')}</span>
              <button type="button" onClick={() => void store.logout()} className="inline-flex items-center gap-1 rounded border border-line px-2 py-1 text-ink-2 hover:bg-surface-3 hover:text-ink-1"><LogOut aria-hidden="true" size={13} /> Sign out</button>
            </div>
          </header>
          <main id="main" ref={mainRef} tabIndex={-1} className="mx-auto w-full max-w-[1400px] flex-1 px-3 py-4 outline-none sm:px-5">
            <ErrorBoundary>
              <Suspense fallback={<Skeleton lines={6} label="Loading section" />}>{content}</Suspense>
            </ErrorBoundary>
          </main>
        </div>
      </div>
    </div>
  );
}
