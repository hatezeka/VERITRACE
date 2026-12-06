import { useEffect, useState, type FormEvent } from 'react';
import { useApp } from '../app/AppContext';
import { Dialog } from '../components/ui/Dialog';
import { FormField } from '../components/ui/FormField';
import { Input, Textarea } from '../components/ui/Input';
import { Button } from '../components/ui/Button';
import { Alert } from '../components/ui/Alert';
import { SyntheticBadge } from '../components/ui/StatusBadge';
import { projectAction } from '../domain/permissions';

export interface SimulatedActionDialogProps {
  open: boolean;
  onClose: () => void;
  title: string;
  capabilityId: string;
  operation: 'request' | 'approve' | 'manage' | 'prepare' | 'review' | 'adjudicate' | 'release';
  targetId: string;
  requesterId?: string;
  askExpiry: boolean;
  /** Called after a simulated request is recorded (never mutates protected state). */
  onRecorded?: (requestId: string) => void;
}

/**
 * Accessible form for a mock action. The action is re-checked by the adapter (defence in depth
 * for the simulation) and can only produce a "simulated request recorded" outcome.
 */
export function SimulatedActionDialog({ open, onClose, title, capabilityId, operation, targetId, requesterId, askExpiry, onRecorded }: SimulatedActionDialogProps) {
  const { adapter, scope, notify } = useApp();
  const [purpose, setPurpose] = useState('');
  const [expiresAt, setExpiresAt] = useState('');
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [denied, setDenied] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const projection = projectAction(scope.actorId, capabilityId, operation, { principalId: scope.principalId, requesterId });

  useEffect(() => {
    if (open) {
      setPurpose('');
      setExpiresAt('');
      setErrors({});
      setDenied(null);
    }
  }, [open]);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    const res = await adapter.simulateAction(scope, { capabilityId, operation, targetId, purpose, expiresAt: askExpiry ? expiresAt : undefined, requesterId });
    setBusy(false);
    if (res.outcome === 'INVALID_INPUT') {
      setErrors(res.errors);
      const first = Object.keys(res.errors)[0];
      if (first) document.getElementById(`sim-${first}`)?.focus();
    } else if (res.outcome === 'DENIED') {
      setDenied(res.reason);
    } else {
      notify({ tone: 'info', title: `Simulated request ${res.requestId} recorded`, body: res.note });
      onRecorded?.(res.requestId);
      onClose();
    }
  }

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={title}
      description={
        <span className="flex flex-wrap items-center gap-1.5">
          <SyntheticBadge /> {capabilityId} · {operation} · target <span className="mono">{targetId}</span>
        </span>
      }
    >
      <form onSubmit={submit} noValidate className="flex flex-col gap-3" aria-describedby="sim-note">
        <p id="sim-note" className="text-xs text-ink-3">
          Prototype simulation: nothing is submitted to any backend and no protected state changes. Authorization is enforced by the backend in a future integration.
        </p>
        {!projection.allowed && <Alert tone="warning" title="Not permitted for the simulated role">{projection.reason}</Alert>}
        {denied && <Alert tone="error" title="Simulated action denied" live="alert">{denied}</Alert>}
        <FormField label="Purpose" required error={errors.purpose} hint="Why is this action needed? 8–280 characters.">
          <Textarea id="sim-purpose" value={purpose} onChange={(e) => setPurpose(e.target.value)} maxLength={400} />
        </FormField>
        {askExpiry && (
          <FormField label="Grant expiry" required error={errors.expiresAt} hint="YYYY-MM-DD, after 2026-12-06 and within 365 days.">
            <Input id="sim-expiresAt" value={expiresAt} onChange={(e) => setExpiresAt(e.target.value)} placeholder="2027-03-01" inputMode="numeric" />
          </FormField>
        )}
        <div className="flex justify-end gap-2 pt-1">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={busy} disabledReason={projection.allowed ? undefined : projection.reason}>
            {busy ? 'Recording…' : 'Record simulated request'}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
