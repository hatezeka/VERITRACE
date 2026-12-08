import { useId, useState, type FormEvent } from 'react';
import { LogIn, ShieldCheck } from 'lucide-react';
import { useSession, useStore } from './core';
import { Alert } from '../../components/ui/Alert';
import { Button } from '../../components/ui/Button';
import { Input } from '../../components/ui/Input';
import { FormField } from '../../components/ui/FormField';

/** Sign-in against the product identity system. Credentials are sent once and never stored. */
export function LoginView() {
  const store = useStore();
  const session = useSession();
  const [tenant, setTenant] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const formId = useId();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    try {
      await store.login(tenant, username, password);
    } catch {
      /* message is in session.notice */
    } finally {
      setPassword('');
      setBusy(false);
    }
  };

  const noticeTone = session.status === 'EXPIRED' ? 'warning' : session.status === 'SIGNED_OUT_BY_USER' ? 'info' : 'error';
  return (
    <main className="flex min-h-screen items-center justify-center bg-surface-0 p-4" aria-labelledby="login-title">
      <div className="w-full max-w-md rounded-lg border border-line bg-surface-1 p-6 shadow-xl">
        <div className="mb-5 flex items-center gap-2">
          <ShieldCheck aria-hidden="true" size={28} className="text-accent" />
          <div className="leading-tight">
            <h1 id="login-title" className="text-lg font-bold tracking-[0.14em] text-ink-1">VERITRACE</h1>
            <p className="text-[12px] text-ink-3">Cyber Trust &amp; Intelligence Platform · Intelligence You Can Verify</p>
          </div>
        </div>
        {session.notice && (
          <div className="mb-4" data-testid="session-notice">
            <Alert tone={noticeTone} title={session.status === 'EXPIRED' ? 'Session ended' : session.status === 'SIGNED_OUT_BY_USER' ? 'Signed out' : 'Sign-in failed'} live="alert">{session.notice}</Alert>
          </div>
        )}
        <form id={formId} onSubmit={submit} className="flex flex-col gap-3" noValidate>
          <FormField label="Tenant" required>
            <Input name="tenant" autoComplete="organization" value={tenant} onChange={(e) => setTenant(e.target.value)} required maxLength={256} />
          </FormField>
          <FormField label="Username" required>
            <Input name="username" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required maxLength={256} />
          </FormField>
          <FormField label="Password" required>
            <Input name="password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required maxLength={256} />
          </FormField>
          <Button type="submit" variant="primary" disabled={busy || !tenant || !username || !password} icon={<LogIn aria-hidden="true" size={15} />}>
            {busy ? 'Signing in…' : 'Sign in'}
          </Button>
        </form>
        <p className="mt-4 text-[11.5px] text-ink-3">
          The session token is kept in memory only and is discarded when this tab is closed or reloaded. Access to every view and action is decided by the server.
        </p>
      </div>
    </main>
  );
}
