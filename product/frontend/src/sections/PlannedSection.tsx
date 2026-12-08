import { CalendarClock } from 'lucide-react';
import type { SectionDef } from '../app/sections';
import { Card } from '../components/ui/Card';
import { rolesWithProjection } from '../components/ViewStates';

/** Explicitly PLANNED section: no functional view, no data, no implied completion. */
export function PlannedSection({ section }: { section: SectionDef }) {
  return (
    <div className="flex flex-col gap-4" data-section-status="PLANNED">
      <div className="flex items-start gap-3 rounded-lg border border-dashed border-line-strong bg-surface-1 p-4">
        <CalendarClock aria-hidden="true" size={22} className="mt-0.5 text-ink-3" />
        <div>
          <p className="text-sm font-semibold text-ink-1">Planned section — not implemented in A01</p>
          <p className="mt-0.5 text-xs text-ink-2">
            {section.id} {section.name} is part of the canonical P33 scope. This prototype only reserves its navigation entry. No data, actions or
            states are shown and no completion is implied.
          </p>
        </div>
      </div>
      <Card title="Canonical definition" subtitle="From FRONTEND_FUNCTIONAL_SPECIFICATION.md (read-only reference)">
        <dl className="grid grid-cols-1 gap-x-6 gap-y-3 text-xs sm:grid-cols-[10rem_1fr]">
          <dt className="text-ink-3">Purpose</dt>
          <dd className="text-ink-1">{section.purpose}</dd>
          <dt className="text-ink-3">Primary users</dt>
          <dd className="text-ink-1">{section.primaryUsers}</dd>
          <dt className="text-ink-3">Modules</dt>
          <dd className="mono text-ink-1">{section.modules.join(', ')}</dd>
          <dt className="text-ink-3">Capabilities</dt>
          <dd className="mono text-ink-1">{section.capabilities.join(', ')}</dd>
          <dt className="text-ink-3">Roles with a grantable projection</dt>
          <dd className="text-ink-1">{rolesWithProjection(section.capabilities).join(', ') || 'None in matrix'}</dd>
          <dt className="text-ink-3">Prototype status</dt>
          <dd className="text-ink-1">PLANNED (canonical status: PLANNED, phase P33)</dd>
        </dl>
      </Card>
    </div>
  );
}
