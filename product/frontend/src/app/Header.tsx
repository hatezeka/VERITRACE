import { useEffect, useRef, useState } from 'react';
import { Bell, ChevronRight, Menu, Moon, Search, Sun, Building2, UserCircle2 } from 'lucide-react';
import { useApp, HUMAN_ACTORS, SIM_TENANTS } from './AppContext';
import { ACTORS } from '../domain/permissions';
import { SYN_TENANTS, FIXTURE_NOW } from '../data/adapters/synthetic/fixtures';
import { Select } from '../components/ui/Input';
import { Button } from '../components/ui/Button';
import { href } from './router';
import { SyntheticBadge } from '../components/ui/StatusBadge';

export interface Crumb {
  label: string;
  to?: string;
}

const NOTIFICATIONS = [
  { id: 'N1', title: 'Synthetic: INC-SYN-0007 integrity check INVALID', at: '08:58 UTC' },
  { id: 'N2', title: 'Synthetic: 2 membership approvals pending in Synthetic Org Alpha', at: '07:30 UTC' },
  { id: 'N3', title: 'Registry, chain and BCBCTI are not connected in this prototype', at: 'session' },
];

export function Header({ crumbs, onOpenNav, onOpenSearch }: { crumbs: Crumb[]; onOpenNav: () => void; onOpenSearch: () => void }) {
  const { scope, setActor, setTenant, theme, setTheme } = useApp();
  const [notifOpen, setNotifOpen] = useState(false);
  const notifRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!notifOpen) return;
    const onDoc = (e: MouseEvent) => !notifRef.current?.contains(e.target as Node) && setNotifOpen(false);
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setNotifOpen(false);
    document.addEventListener('mousedown', onDoc);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDoc);
      document.removeEventListener('keydown', onKey);
    };
  }, [notifOpen]);

  return (
    <header className="flex flex-col gap-2 border-b border-line bg-surface-1 px-3 py-2 sm:px-5">
      <div className="flex items-center gap-2">
        <Button variant="ghost" size="sm" className="lg:hidden" aria-label="Open navigation" onClick={onOpenNav} icon={<Menu aria-hidden="true" size={18} />} />
        <nav aria-label="Breadcrumb" className="min-w-0 flex-1">
          <ol className="flex min-w-0 items-center gap-1 text-[13px] text-ink-3">
            {crumbs.map((c, i) => (
              <li key={`${c.label}-${i}`} className="flex min-w-0 items-center gap-1">
                {i > 0 && <ChevronRight aria-hidden="true" size={13} />}
                {c.to && i < crumbs.length - 1 ? (
                  <a href={c.to} className="truncate hover:text-ink-1">
                    {c.label}
                  </a>
                ) : (
                  <span aria-current={i === crumbs.length - 1 ? 'page' : undefined} className="truncate text-ink-1">
                    {c.label}
                  </span>
                )}
              </li>
            ))}
          </ol>
        </nav>
        <Button variant="secondary" size="sm" onClick={onOpenSearch} icon={<Search aria-hidden="true" size={14} />} aria-keyshortcuts="Control+K"className="min-w-0">
          <span className="sr-only sm:not-sr-only">Search</span>
          <kbd aria-hidden="true" className="ml-1 hidden rounded border border-line px-1 text-[10px] text-ink-3 md:inline">Ctrl K</kbd>
        </Button>
        <div className="relative" ref={notifRef}>
          <Button
            variant="ghost"
            size="sm"
            aria-label={`Notifications, ${NOTIFICATIONS.length} synthetic`}
            aria-expanded={notifOpen}
            aria-controls="notif-panel"
            onClick={() => setNotifOpen((o) => !o)}
            icon={<Bell aria-hidden="true" size={16} />}
          >
            <span aria-hidden="true" className="rounded-full bg-accent px-1.5 text-[10px] font-bold text-accent-ink">
              {NOTIFICATIONS.length}
            </span>
          </Button>
          {notifOpen && (
            <div id="notif-panel" role="region" aria-label="Notifications" className="absolute right-0 z-40 mt-1 w-80 rounded-lg border border-line-strong bg-surface-1 p-2 shadow-xl">
              <div className="flex items-center justify-between px-1 pb-1.5">
                <h2 className="text-xs font-semibold text-ink-1">Notifications</h2>
                <SyntheticBadge />
              </div>
              <ul className="flex flex-col divide-y divide-line">
                {NOTIFICATIONS.map((n) => (
                  <li key={n.id} className="px-1 py-1.5 text-xs">
                    <p className="text-ink-1">{n.title}</p>
                    <p className="text-ink-3">{n.at}</p>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
        <Button
          variant="ghost"
          size="sm"
          aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
          onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
          icon={theme === 'dark' ? <Sun aria-hidden="true" size={16} /> : <Moon aria-hidden="true" size={16} />}
        />
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs" role="group" aria-label="Simulated session context">
        <label className="flex items-center gap-1.5 text-ink-3">
          <Building2 aria-hidden="true" size={14} />
          <span>Tenant</span>
          <Select
            aria-label="Simulated tenant context"
            className="h-7 w-auto py-0 text-xs"
            value={scope.tenantId}
            onChange={(e) => setTenant(e.target.value)}
            options={SIM_TENANTS.map((t) => ({ value: t, label: SYN_TENANTS.find((x) => x.id === t)?.name ?? t }))}
          />
        </label>
        <label className="flex items-center gap-1.5 text-ink-3">
          <UserCircle2 aria-hidden="true" size={14} />
          <span>Simulated role</span>
          <Select
            aria-label="Simulated actor profile"
            className="h-7 w-auto py-0 text-xs"
            value={scope.actorId}
            onChange={(e) => setActor(e.target.value)}
            options={HUMAN_ACTORS.map((a) => ({ value: a, label: ACTORS.find((x) => x.id === a)?.name ?? a }))}
          />
        </label>
        <span className="text-ink-3">
          Principal <span className="mono text-ink-2">{scope.principalId}</span>
        </span>
        <span className="text-ink-3">Fixture clock {FIXTURE_NOW}</span>
        <a className="sr-only-focusable text-accent underline" href={href('users-and-roles', null, { tab: 'matrix' })}>
          View permission matrix
        </a>
      </div>
    </header>
  );
}
