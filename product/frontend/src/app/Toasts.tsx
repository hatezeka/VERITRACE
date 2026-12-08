import { X } from 'lucide-react';
import { useApp } from './AppContext';
import { Alert } from '../components/ui/Alert';

export function Toasts() {
  const { toasts, dismissToast } = useApp();
  return (
    <div aria-live="polite" aria-label="Notifications feed" role="region" className="pointer-events-none fixed bottom-3 right-3 z-40 flex w-[min(24rem,calc(100vw-1.5rem))] flex-col gap-2">
      {toasts.map((t) => (
        <div key={t.id} className="pointer-events-auto rounded-lg bg-surface-1 shadow-xl">
          <Alert
            tone={t.tone}
            title={t.title}
            actions={
              <button type="button" aria-label="Dismiss notification" className="rounded p-0.5 text-ink-3 hover:text-ink-1" onClick={() => dismissToast(t.id)}>
                <X aria-hidden="true" size={14} />
              </button>
            }
          >
            {t.body}
          </Alert>
        </div>
      ))}
    </div>
  );
}
