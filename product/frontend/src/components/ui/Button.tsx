import { forwardRef, useId, type ButtonHTMLAttributes, type ReactNode } from 'react';
import { cn } from './cn';

export type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger';
export type ButtonSize = 'sm' | 'md';

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  icon?: ReactNode;
  /**
   * When set, the button is rendered `aria-disabled` (still focusable so the reason is
   * discoverable by keyboard and screen-reader users) and clicks are suppressed.
   */
  disabledReason?: string;
}

const variants: Record<ButtonVariant, string> = {
  primary: 'bg-accent text-accent-ink hover:bg-accent-strong border-transparent font-semibold',
  secondary: 'bg-surface-2 text-ink-1 border-line hover:bg-surface-3',
  ghost: 'bg-transparent text-ink-2 border-transparent hover:bg-surface-3 hover:text-ink-1',
  danger: 'bg-transparent text-st-invalid border-st-invalid/60 hover:bg-st-invalid/10',
};
const sizes: Record<ButtonSize, string> = {
  sm: 'h-8 px-2.5 text-[13px] gap-1.5',
  md: 'h-9 px-3.5 text-sm gap-2',
};

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { variant = 'secondary', size = 'md', icon, disabledReason, className, children, onClick, type = 'button', ...rest },
  ref,
) {
  const reasonId = useId();
  const blocked = Boolean(disabledReason);
  return (
    <>
      <button
        ref={ref}
        type={type}
        {...rest}
        aria-disabled={blocked || rest.disabled ? true : undefined}
        aria-describedby={blocked ? cn(rest['aria-describedby'], reasonId) : rest['aria-describedby']}
        title={blocked ? disabledReason : rest.title}
        onClick={(e) => {
          if (blocked) {
            e.preventDefault();
            return;
          }
          onClick?.(e);
        }}
        className={cn(
          'inline-flex items-center justify-center rounded-md border whitespace-nowrap select-none',
          variants[variant],
          sizes[size],
          (blocked || rest.disabled) && 'opacity-55 cursor-not-allowed hover:bg-inherit',
          className,
        )}
      >
        {icon}
        {children}
      </button>
      {blocked && (
        <span id={reasonId} className="sr-only">
          Unavailable: {disabledReason}
        </span>
      )}
    </>
  );
});
