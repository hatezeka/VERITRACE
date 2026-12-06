import { cloneElement, isValidElement, useId, type ReactElement, type ReactNode } from 'react';
import { AlertCircle } from 'lucide-react';

export interface FormFieldProps {
  label: string;
  /** Exactly one input/select/textarea element; it receives id, aria-invalid and aria-describedby. */
  children: ReactElement<Record<string, unknown>>;
  hint?: ReactNode;
  error?: string | null;
  required?: boolean;
}

/** Accessible label/hint/error wiring for a single control (WCAG 1.3.1, 3.3.1, 3.3.2). */
export function FormField({ label, children, hint, error, required }: FormFieldProps) {
  const generated = useId();
  const childId = isValidElement(children) ? (children.props as { id?: unknown }).id : undefined;
  const id = typeof childId === 'string' && childId ? childId : generated;
  const hintId = `${id}-hint`;
  const errId = `${id}-err`;
  const describedBy = [hint ? hintId : null, error ? errId : null].filter(Boolean).join(' ') || undefined;
  const control = isValidElement(children)
    ? cloneElement(children, {
        id,
        'aria-invalid': error ? true : undefined,
        'aria-describedby': describedBy,
        'aria-required': required || undefined,
      })
    : children;
  return (
    <div className="flex flex-col gap-1">
      <label htmlFor={id} className="text-[13px] font-medium text-ink-2">
        {label}
        {required && <span aria-hidden="true" className="text-st-invalid"> *</span>}
        {required && <span className="sr-only"> (required)</span>}
      </label>
      {control}
      {hint && (
        <p id={hintId} className="text-xs text-ink-3">
          {hint}
        </p>
      )}
      {error && (
        <p id={errId} className="flex items-center gap-1 text-xs text-st-invalid" role="alert">
          <AlertCircle aria-hidden="true" size={13} /> {error}
        </p>
      )}
    </div>
  );
}
