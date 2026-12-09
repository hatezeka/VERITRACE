import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import type { DataAdapter, FixtureScenario } from '../data/adapters/types';
import { FIXTURE_SCENARIOS } from '../data/adapters/types';
import { createSyntheticAdapter } from '../data/adapters/synthetic/syntheticAdapter';
import { PRINCIPALS } from '../data/adapters/synthetic/fixtures';
import type { SimulatedScope } from '../domain/viewModels';
import { isKnownActor } from '../domain/permissions';

export type Theme = 'dark' | 'light';
export interface Toast {
  id: number;
  tone: 'info' | 'success' | 'warning' | 'error';
  title: string;
  body?: string;
}

interface AppState {
  scope: SimulatedScope;
  setActor: (actorId: string) => void;
  setTenant: (tenantId: string) => void;
  theme: Theme;
  setTheme: (t: Theme) => void;
  reduceMotion: boolean;
  setReduceMotion: (v: boolean) => void;
  scenario: FixtureScenario;
  setScenario: (s: FixtureScenario) => void;
  adapter: DataAdapter;
  toasts: Toast[];
  notify: (t: Omit<Toast, 'id'>) => void;
  dismissToast: (id: number) => void;
}

const Ctx = createContext<AppState | null>(null);

export const HUMAN_ACTORS = [
  'ACT-SOC-MANAGER', 'ACT-ORG-ADMIN', 'ACT-PLATFORM', 'ACT-ANALYST', 'ACT-INCIDENT', 'ACT-FORENSIC',
  'ACT-CTI', 'ACT-CUSTODIAN', 'ACT-AUDITOR', 'ACT-VERIFIER', 'ACT-STAKEHOLDER',
] as const;
export const SIM_TENANTS = ['TEN-SYN-ALPHA', 'TEN-SYN-BRAVO', 'TEN-SYN-CHARLIE'] as const;

/** Pick a synthetic principal holding the actor profile in the tenant (for SoD simulation). */
export function principalFor(actorId: string, tenantId: string): string {
  return PRINCIPALS.find((p) => p.tenantId === tenantId && p.roles.some((r) => r.actorProfile === actorId))?.id ?? `PRN-SYN-SIMULATED-${actorId.replace('ACT-', '')}`;
}

function readStored<T extends string>(key: string, allowed: readonly T[], fallback: T): T {
  try {
    const v = window.sessionStorage.getItem(key);
    return v && (allowed as readonly string[]).includes(v) ? (v as T) : fallback;
  } catch {
    return fallback;
  }
}

export function AppProvider({ children, adapter: injected, initialScenario, latencyMs }: { children: ReactNode; adapter?: DataAdapter; initialScenario?: FixtureScenario; latencyMs?: number }) {
  const [actorId, setActorId] = useState<string>(() => readStored('vt.actor', HUMAN_ACTORS, 'ACT-SOC-MANAGER'));
  const [tenantId, setTenantId] = useState<string>(() => readStored('vt.tenant', SIM_TENANTS, 'TEN-SYN-ALPHA'));
  const [theme, setTheme] = useState<Theme>(() => readStored('vt.theme', ['dark', 'light'] as const, 'dark'));
  const [reduceMotion, setReduceMotion] = useState(false);
  const [scenario, setScenario] = useState<FixtureScenario>(() => initialScenario ?? readStored('vt.scenario', FIXTURE_SCENARIOS, 'nominal'));
  const [toasts, setToasts] = useState<Toast[]>([]);
  const synthetic = useMemo(() => createSyntheticAdapter({ latencyMs }), [latencyMs]);
  useLayoutEffect(() => { synthetic.setScenario(scenario); }, [scenario, synthetic]);
  const toastId = useRef(0);

  const adapter = injected ?? synthetic;

  useEffect(() => {
    const root = document.documentElement;
    root.classList.toggle('dark', theme === 'dark');
    root.classList.toggle('light', theme === 'light');
    root.classList.toggle('reduce-motion', reduceMotion);
    try {
      sessionStorage.setItem('vt.theme', theme);
      sessionStorage.setItem('vt.actor', actorId);
      sessionStorage.setItem('vt.tenant', tenantId);
      sessionStorage.setItem('vt.scenario', scenario);
    } catch {
      /* storage unavailable: preferences are session-only */
    }
  }, [theme, reduceMotion, actorId, tenantId, scenario]);

  const notify = useCallback((t: Omit<Toast, 'id'>) => {
    toastId.current += 1;
    const id = toastId.current;
    setToasts((ts) => [...ts.slice(-3), { ...t, id }]);
    window.setTimeout(() => setToasts((ts) => ts.filter((x) => x.id !== id)), 7000);
  }, []);
  const dismissToast = useCallback((id: number) => setToasts((ts) => ts.filter((x) => x.id !== id)), []);

  const value = useMemo<AppState>(
    () => ({
      scope: { actorId, tenantId, principalId: principalFor(actorId, tenantId) },
      setActor: (a) => isKnownActor(a) && setActorId(a),
      setTenant: (t) => (SIM_TENANTS as readonly string[]).includes(t) && setTenantId(t),
      theme, setTheme, reduceMotion, setReduceMotion, scenario, setScenario, adapter, toasts, notify, dismissToast,
    }),
    [actorId, tenantId, theme, reduceMotion, scenario, adapter, toasts, notify, dismissToast],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useApp(): AppState {
  const v = useContext(Ctx);
  if (!v) throw new Error('useApp must be used within AppProvider');
  return v;
}
