import { inventoryFor } from '../domain/inventory';
import { SectionHeader } from '../ui/core';
import { PackageList } from './VerificationLive';

/** DASH-11 (partial): in MEC04.02 the only report entity is the verification package. */
export function ReportsLive() {
  return (
    <div className="flex flex-col gap-4">
      <SectionHeader inv={inventoryFor('DASH-11')} />
      <PackageList section="reports" />
    </div>
  );
}
