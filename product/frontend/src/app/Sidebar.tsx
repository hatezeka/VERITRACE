import { Lock, ShieldCheck } from 'lucide-react';
import { SECTIONS, SECTION_GROUPS, isDeveloped, type SectionDef } from './sections';
import { href } from './router';
import { cn } from '../components/ui/cn';
import { rolesWithProjection } from '../components/ViewStates';
import { ACTORS } from '../domain/permissions';

export function sectionInScope(section: SectionDef, actorId: string): boolean {
  const name = ACTORS.find((a) => a.id === actorId)?.name;
  return Boolean(name && rolesWithProjection(section.projectionCapabilities ?? section.capabilities).includes(name));
}

export function Sidebar({ activeSlug, actorId, onNavigate }: { activeSlug: string; actorId: string; onNavigate?: () => void }) {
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
        {SECTION_GROUPS.map((g) => (
          <div key={g} className="mb-3">
            <h2 className="px-2 pb-1 text-[10.5px] font-semibold uppercase tracking-[0.12em] text-ink-3">{g}</h2>
            <ul className="flex flex-col gap-px">
              {SECTIONS.filter((s) => s.group === g).map((s) => {
                const active = s.slug === activeSlug;
                const inScope = sectionInScope(s, actorId);
                const Icon = s.icon;
                return (
                  <li key={s.id}>
                    <a
                      href={href(s.slug)}
                      onClick={onNavigate}
                      aria-current={active ? 'page' : undefined}
                      data-section={s.id}
                      className={cn(
                        'group flex items-center gap-2.5 rounded-md px-2 py-1.5 text-[13px]',
                        active ? 'bg-accent/12 text-ink-1 shadow-[inset_2px_0_0_var(--accent)]' : 'text-ink-2 hover:bg-surface-3 hover:text-ink-1',
                      )}
                    >
                      <Icon aria-hidden="true" size={16} className={active ? 'text-accent' : 'text-ink-3 group-hover:text-ink-2'} />
                      <span className="flex-1 truncate">{s.name}</span>
                      {!isDeveloped(s) && (
                        <span className="rounded border border-line px-1 text-[9.5px] font-semibold uppercase tracking-wide text-ink-3">
                          Planned
                        </span>
                      )}
                      {!inScope && (
                        <>
                          <Lock aria-hidden="true" size={12} className="text-ink-3" />
                          <span className="sr-only">(outside simulated role scope)</span>
                        </>
                      )}
                      <span className="sr-only">{s.id}</span>
                    </a>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </div>
      <p className="border-t border-line px-4 py-2.5 text-[10.5px] text-ink-3">Master Architecture V3.0 · P33 prototype (A01–A04)</p>
    </nav>
  );
}
