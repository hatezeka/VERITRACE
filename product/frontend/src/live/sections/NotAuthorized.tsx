import { SectionHeader } from '../ui/core';
import type { SectionInventory } from '../domain/inventory';
import { DeniedState } from '../../components/ui/States';

/** Shown when a user navigates directly to a connected section their role cannot read. No request is made. */
export function NotAuthorized({ inv }: { inv: SectionInventory }) {
  return (
    <div className="flex flex-col gap-4" data-testid="not-authorized">
      <SectionHeader inv={inv} />
      <DeniedState title="Not authorized for your role">
        This section requires one of the operations <span className="font-mono">{inv.visibleWith.join(', ')}</span>. Your server-issued operations do not include them. The server enforces this independently of the console.
      </DeniedState>
    </div>
  );
}
