import { useMemo } from 'react';
import { SessionStore } from '../session';
import { SessionProvider, useSession } from './core';
import { LoginView } from './LoginView';
import { LiveShell } from './LiveShell';

function Gate() {
  const s = useSession();
  return s.status === 'ACTIVE' && s.principal ? <LiveShell key={s.epoch} /> : <LoginView />;
}

export function LiveApp() {
  const store = useMemo(() => new SessionStore(), []);
  return <SessionProvider store={store}><Gate /></SessionProvider>;
}
