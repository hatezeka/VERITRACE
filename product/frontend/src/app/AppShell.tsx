import { Suspense, lazy, useEffect, useRef, useState } from 'react';
import { X } from 'lucide-react';
import { useApp } from './AppContext';
import { useRoute, href } from './router';
import { SECTIONS, isDeveloped, sectionBySlug } from './sections';
import { Sidebar } from './Sidebar';
import { Header, type Crumb } from './Header';
import { MockBanner } from './MockBanner';
import { Toasts } from './Toasts';
import { SearchPalette } from './SearchPalette';
import { ErrorBoundary } from './ErrorBoundary';
import { CommandSection } from '../sections/CommandSection';
import { AssetsSection } from '../sections/AssetsSection';
import { OrganizationsSection } from '../sections/OrganizationsSection';
import { UsersRolesSection } from '../sections/UsersRolesSection';
import { PlannedSection } from '../sections/PlannedSection';
import { EvidenceVaultSection } from '../sections/EvidenceVaultSection';
import { ProvenanceSection } from '../sections/ProvenanceSection';
import { CustodySection } from '../sections/CustodySection';
import { IncidentsSection } from '../sections/IncidentsSection';
import { SyntheticBadge } from '../components/ui/StatusBadge';
import { Skeleton } from '../components/ui/States';

// A03 sections are route-level lazy chunks (OD-A03-07), so A01/A02 initial JS does not grow with them.
const SocSection = lazy(() => import('../sections/SocSection').then((m) => ({ default: m.SocSection })));
const ThreatIntelSection = lazy(() => import('../sections/ThreatIntelSection').then((m) => ({ default: m.ThreatIntelSection })));
const AiSection = lazy(() => import('../sections/AiSection').then((m) => ({ default: m.AiSection })));
const RegistrySection = lazy(() => import('../sections/RegistrySection').then((m) => ({ default: m.RegistrySection })));
// A04 sections are route-level lazy chunks too (A04 fixtures and verification code load on demand).
const IndependentVerificationSection = lazy(() => import('../sections/IndependentVerificationSection').then((m) => ({ default: m.IndependentVerificationSection })));
const ReportsSection = lazy(() => import('../sections/ReportsSection').then((m) => ({ default: m.ReportsSection })));
const AuditSection = lazy(() => import('../sections/AuditSection').then((m) => ({ default: m.AuditSection })));
const SystemHealthSection = lazy(() => import('../sections/SystemHealthSection').then((m) => ({ default: m.SystemHealthSection })));
import { DeniedState } from '../components/ui/States';

export function AppShell() {
  const route = useRoute();
  const { scope } = useApp();
  const [navOpen, setNavOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const mainRef = useRef<HTMLElement>(null);
  const section = sectionBySlug(route.slug);

  // Move focus to the main heading on navigation so keyboard/screen-reader users land in context.
  const first = useRef(true);
  useEffect(() => {
    if (first.current) {
      first.current = false;
      return;
    }
    document.getElementById('page-title')?.focus();
  }, [route.slug, route.detail]);

  useEffect(() => {
    document.title = `${section?.name ?? 'Not found'} — VERITRACE prototype (synthetic)`;
  }, [section]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setSearchOpen(true);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => {
    if (!navOpen) return;
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setNavOpen(false);
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [navOpen]);

  const developed = SECTIONS.filter(isDeveloped).length;
  const crumbs: Crumb[] = [{ label: 'VERITRACE', to: href('command') }];
  if (section) crumbs.push({ label: section.name, to: href(section.slug) });
  if (route.detail) crumbs.push({ label: route.detail });

  let content;
  if (!section) content = <DeniedState title="Section not found">The requested section does not exist. Choose one of the sixteen canonical sections.</DeniedState>;
  else if (section.slug === 'command') content = <CommandSection />;
  else if (section.slug === 'assets') content = <AssetsSection route={route} />;
  else if (section.slug === 'organizations') content = <OrganizationsSection route={route} />;
  else if (section.slug === 'users-and-roles') content = <UsersRolesSection route={route} />;
  else if (section.slug === 'evidence-vault') content = <EvidenceVaultSection route={route} />;
  else if (section.slug === 'evidence-provenance') content = <ProvenanceSection route={route} />;
  else if (section.slug === 'chain-of-custody') content = <CustodySection route={route} />;
  else if (section.slug === 'incident-management') content = <IncidentsSection route={route} />;
  else if (section.slug === 'soc') content = <SocSection route={route} />;
  else if (section.slug === 'threat-intelligence') content = <ThreatIntelSection route={route} />;
  else if (section.slug === 'artificial-intelligence') content = <AiSection route={route} />;
  else if (section.slug === 'registry') content = <RegistrySection route={route} />;
  else if (section.slug === 'independent-verification') content = <IndependentVerificationSection route={route} />;
  else if (section.slug === 'reports') content = <ReportsSection route={route} />;
  else if (section.slug === 'audit') content = <AuditSection route={route} />;
  else if (section.slug === 'system-health') content = <SystemHealthSection route={route} />;
  else content = <PlannedSection section={section} />;

  return (
    <div className="flex min-h-screen flex-col">
      <a
        href="#main"
        onClick={(e) => {
          // The hash router owns location.hash; move focus without changing the route.
          e.preventDefault();
          mainRef.current?.focus();
        }}
        className="sr-only-focusable fixed left-2 top-2 z-[60] rounded bg-accent px-3 py-2 text-sm font-semibold text-accent-ink">
        Skip to main content
      </a>
      <MockBanner />
      <div className="flex flex-1">
        <aside className="sticky top-0 hidden h-screen w-60 shrink-0 border-r border-line bg-surface-1 lg:block">
          <Sidebar activeSlug={route.slug} actorId={scope.actorId} />
        </aside>
        {navOpen && (
          <div className="fixed inset-0 z-50 flex lg:hidden" role="dialog" aria-modal="true" aria-label="Navigation">
            <div className="w-72 max-w-[85vw] border-r border-line bg-surface-1 shadow-2xl">
              <div className="flex justify-end p-1">
                <button type="button" aria-label="Close navigation" autoFocus onClick={() => setNavOpen(false)} className="rounded p-2 text-ink-3 hover:text-ink-1">
                  <X aria-hidden="true" size={18} />
                </button>
              </div>
              <div className="h-[calc(100%-2.75rem)]">
                <Sidebar activeSlug={route.slug} actorId={scope.actorId} onNavigate={() => setNavOpen(false)} />
              </div>
            </div>
            <button type="button" aria-label="Close navigation overlay" tabIndex={-1} className="flex-1 bg-black/60" onClick={() => setNavOpen(false)} />
          </div>
        )}
        <div className="flex min-w-0 flex-1 flex-col">
          <Header crumbs={crumbs} onOpenNav={() => setNavOpen(true)} onOpenSearch={() => setSearchOpen(true)} />
          <main id="main" ref={mainRef} tabIndex={-1} className="flex-1 px-3 py-4 sm:px-5 lg:px-6">
            <div className="mx-auto flex max-w-[1600px] flex-col gap-4">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <div className="flex flex-wrap items-baseline gap-3">
                  <h1 id="page-title" tabIndex={-1} className="text-xl font-semibold text-ink-1 outline-none">
                    {section?.name ?? 'Not found'}
                  </h1>
                  {section && <span className="mono text-xs text-ink-3">{section.id} · {section.modules.join(', ')}</span>}
                  {section && (isDeveloped(section) ? <SyntheticBadge /> : <span className="rounded border border-line px-1.5 text-[10px] font-semibold uppercase text-ink-3">Planned</span>)}
                </div>
                {section && <p className="max-w-2xl text-xs text-ink-3">{section.purpose}</p>}
              </div>
              <ErrorBoundary resetKey={`${route.slug}/${route.detail ?? ''}`} label={section?.name ?? 'Page'}>
                <Suspense fallback={<Skeleton lines={6} label="Loading section" />}>{content}</Suspense>
              </ErrorBoundary>
            </div>
          </main>
          <footer className="border-t border-line px-5 py-2 text-[11px] text-ink-3">
            VERITRACE A01–A04 frontend prototype · {SECTIONS.length} canonical sections ({developed} prototyped, {SECTIONS.length - developed} planned) · synthetic data · not a production system
          </footer>
        </div>
      </div>
      <SearchPalette open={searchOpen} onClose={() => setSearchOpen(false)} />
      <Toasts />
    </div>
  );
}
