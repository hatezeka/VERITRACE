import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { StatusBadge, RiskBadge, LifecycleBadge } from './StatusBadge';
import { VerificationResult, EvidenceRef, UncertaintyIndicator } from './Evidence';
import { DataTable } from './DataTable';
import { Tabs } from './Tabs';
import { Dialog } from './Dialog';
import { FormField } from './FormField';
import { Input, SearchInput } from './Input';
import { Pagination, pageCount } from './Pagination';
import { Button } from './Button';
import { OutcomeBar } from '../viz/OutcomeBar';
import { ErrorState, UnavailableState, EmptyState, Skeleton } from './States';

describe('StatusBadge', () => {
  it('renders text and icon, never colour alone', () => {
    render(<StatusBadge status="INVALID" context="Integrity" />);
    const el = screen.getByText('Invalid').closest('[data-status]')!;
    expect(el).toHaveAttribute('data-status', 'INVALID');
    expect(el.querySelector('svg')).not.toBeNull();
    expect(el).toHaveTextContent('Integrity: Invalid');
  });
  it.each(['verified', 'SUCCESS', '<b>VERIFIED</b>', 42, null])('never shows %j as verified', (v) => {
    render(<StatusBadge status={v} />);
    expect(screen.queryByText('Verified')).toBeNull();
    expect(screen.getByText(/Unknown \(unrecognised value\)/)).toBeInTheDocument();
  });
  it('risk badge is a separate axis with its own wording', () => {
    render(<RiskBadge risk="HIGH" />);
    expect(screen.getByText(/high risk/i)).toBeInTheDocument();
    expect(screen.queryByText(/verified/i)).toBeNull();
  });
  it('lifecycle badge renders unknown values as unknown', () => {
    render(<LifecycleBadge status={'"><svg onload=alert(1)>'} />);
    expect(screen.getByText('Unknown status')).toBeInTheDocument();
    expect(document.querySelector('svg[onload]')).toBeNull();
  });
});

describe('VerificationResult', () => {
  it('missing or unavailable evidence never yields a verified summary', () => {
    const { container } = render(
      <VerificationResult
        checks={[
          { id: 'a', label: 'Digest', kind: 'DETERMINISTIC', status: 'VERIFIED', required: true },
          { id: 'b', label: 'Registry', kind: 'EXTERNAL', status: 'UNAVAILABLE', required: true },
        ]}
      />,
    );
    expect(container.querySelector('[data-summary]')).toHaveAttribute('data-summary', 'UNAVAILABLE');
  });
  it('high model confidence does not override a deterministic INVALID', () => {
    const { container } = render(
      <VerificationResult
        checks={[
          { id: 'a', label: 'Digest', kind: 'DETERMINISTIC', status: 'INVALID', required: true },
          { id: 'b', label: 'Classifier', kind: 'MODEL_ASSISTED', status: 'VERIFIED', required: false },
        ]}
        modelConfidence={0.99}
        modelLabel="ML"
      />,
    );
    expect(container.querySelector('[data-summary]')).toHaveAttribute('data-summary', 'INVALID');
    expect(screen.getByTestId('model-confidence')).toHaveTextContent('informational only');
    expect(screen.getByTestId('model-confidence')).toHaveTextContent('invalid');
  });
  it('malformed model confidence is ignored, not displayed as a number', () => {
    render(<VerificationResult checks={[{ id: 'a', label: 'D', kind: 'DETERMINISTIC', status: 'VERIFIED', required: true }]} modelConfidence={7} />);
    expect(screen.getByTestId('model-confidence')).toHaveTextContent(/not available or malformed/);
  });
});

describe('EvidenceRef and UncertaintyIndicator', () => {
  it('shows absence of digest explicitly', () => {
    render(<EvidenceRef ev={{ id: 'EV-1', kind: 'ORIGINAL', version: 1, digest: null, integrity: 'MISSING', observedAt: null }} />);
    expect(screen.getByText('No digest recorded')).toBeInTheDocument();
    expect(screen.getByText('Missing evidence')).toBeInTheDocument();
    expect(screen.getByText('Synthetic')).toBeInTheDocument();
  });
  it('null uncertainty is "not assessed", never low', () => {
    render(<UncertaintyIndicator value={{ level: null, basis: 'none' }} />);
    expect(screen.getByText('Uncertainty not assessed')).toBeInTheDocument();
  });
});

describe('OutcomeBar', () => {
  it('counts unrecognised keys as Unknown and drops invalid counts', () => {
    render(<OutcomeBar label="x" counts={{ VERIFIED: 5, verified: 3, INVALID: -2, MISSING: Number.NaN }} />);
    const list = screen.getByRole('list', { name: 'x' });
    expect(within(list).getAllByRole('listitem')).toHaveLength(2);
    expect(list).toHaveTextContent('Verified5');
    expect(list).toHaveTextContent('Unknown3');
    expect(list).not.toHaveTextContent('Invalid');
  });
});

describe('DataTable', () => {
  const rows = [
    { id: 'b', n: 2 },
    { id: 'a', n: 3 },
    { id: 'c', n: 1 },
  ];
  it('has a caption, column headers and row headers, and sorts by keyboard', async () => {
    const user = userEvent.setup();
    render(
      <DataTable
        caption="Numbers"
        rows={rows}
        rowKey={(r) => r.id}
        columns={[
          { key: 'id', header: 'ID', rowHeader: true, render: (r) => r.id, sortValue: (r) => r.id },
          { key: 'n', header: 'N', render: (r) => r.n, sortValue: (r) => r.n },
        ]}
      />,
    );
    const table = screen.getByRole('table', { name: 'Numbers' });
    expect(within(table).getAllByRole('columnheader')).toHaveLength(2);
    expect(within(table).getAllByRole('rowheader').map((c) => c.textContent)).toEqual(['b', 'a', 'c']);
    const btn = within(table).getByRole('button', { name: /^N/ });
    btn.focus();
    await user.keyboard('{Enter}');
    expect(within(table).getAllByRole('rowheader').map((c) => c.textContent)).toEqual(['c', 'b', 'a']);
    expect(btn.closest('th')).toHaveAttribute('aria-sort', 'ascending');
    await user.keyboard('{Enter}');
    expect(btn.closest('th')).toHaveAttribute('aria-sort', 'descending');
  });
  it('renders the empty slot when there are no rows', () => {
    render(<DataTable caption="E" rows={[]} rowKey={() => ''} columns={[{ key: 'a', header: 'A', render: () => null }]} empty="Nothing here" />);
    expect(screen.getByText('Nothing here')).toBeInTheDocument();
  });
});

describe('Tabs', () => {
  function T() {
    const [v, setV] = useState('a');
    return <Tabs label="T" value={v} onChange={setV} items={[{ id: 'a', label: 'A', content: 'PA' }, { id: 'b', label: 'B', content: 'PB' }, { id: 'c', label: 'C', content: 'PC' }]} />;
  }
  it('supports arrow, Home and End keys with roving tabindex', async () => {
    const user = userEvent.setup();
    render(<T />);
    const [a, , c] = screen.getAllByRole('tab');
    a!.focus();
    await user.keyboard('{ArrowRight}');
    expect(screen.getByRole('tabpanel')).toHaveTextContent('PB');
    await user.keyboard('{End}');
    expect(c).toHaveFocus();
    expect(c).toHaveAttribute('aria-selected', 'true');
    expect(a).toHaveAttribute('tabindex', '-1');
    await user.keyboard('{ArrowRight}');
    expect(screen.getByRole('tabpanel')).toHaveTextContent('PA');
  });
});

describe('Dialog', () => {
  function D() {
    const [open, setOpen] = useState(false);
    return (
      <div id="root">
        <button onClick={() => setOpen(true)}>Open</button>
        <Dialog open={open} onClose={() => setOpen(false)} title="Dlg">
          <input aria-label="first" />
          <button>last</button>
        </Dialog>
      </div>
    );
  }
  it('moves focus in, traps Tab, closes on Escape and restores focus', async () => {
    const user = userEvent.setup();
    render(<D />);
    const opener = screen.getByRole('button', { name: 'Open' });
    await user.click(opener);
    const dlg = screen.getByRole('dialog', { name: 'Dlg' });
    expect(dlg).toHaveAttribute('aria-modal', 'true');
    expect(screen.getByRole('button', { name: 'Close dialog' })).toHaveFocus();
    await user.tab();
    await user.tab();
    expect(screen.getByRole('button', { name: 'last' })).toHaveFocus();
    await user.tab();
    expect(screen.getByRole('button', { name: 'Close dialog' })).toHaveFocus();
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(opener).toHaveFocus();
  });
});

describe('Form controls', () => {
  it('FormField wires label, hint, error and aria-invalid', () => {
    render(
      <FormField label="Purpose" hint="Why" error="Too short" required>
        <Input />
      </FormField>,
    );
    const input = screen.getByLabelText(/Purpose/);
    expect(input).toHaveAttribute('aria-invalid', 'true');
    expect(input).toHaveAccessibleDescription('Why Too short');
    expect(screen.getByRole('alert')).toHaveTextContent('Too short');
  });
  it('SearchInput has an accessible name and clear button', async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();
    render(<SearchInput label="Find" value="abc" onChange={onChange} />);
    expect(screen.getByRole('searchbox', { name: 'Find' })).toHaveAttribute('maxlength', '200');
    await user.click(screen.getByRole('button', { name: 'Clear Find' }));
    expect(onChange).toHaveBeenCalledWith('');
  });
  it('Button with disabledReason is focusable, announces the reason, and suppresses clicks', async () => {
    const user = userEvent.setup();
    const onClick = vi.fn();
    render(<Button disabledReason="No grant" onClick={onClick}>Do it</Button>);
    const b = screen.getByRole('button', { name: 'Do it' });
    expect(b).toHaveAttribute('aria-disabled', 'true');
    expect(b).toHaveAccessibleDescription('Unavailable: No grant');
    await user.click(b);
    expect(onClick).not.toHaveBeenCalled();
  });
  it('Pagination bounds and labels pages', async () => {
    const user = userEvent.setup();
    const on = vi.fn();
    expect(pageCount(0, 25)).toBe(1);
    expect(pageCount(51, 25)).toBe(3);
    render(<Pagination page={1} pageSize={25} total={51} onPageChange={on} />);
    expect(screen.getByText('Rows 1–25 of 51')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Previous page' })).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'Next page' }));
    expect(on).toHaveBeenCalledWith(2);
  });
});

describe('State components', () => {
  it('distinguish loading, empty, error and unavailable', () => {
    const { container } = render(
      <>
        <Skeleton />
        <EmptyState />
        <ErrorState message="boom" correlationId="corr-1" />
        <UnavailableState dependency="Registry" lastObserved={null} />
      </>,
    );
    const states = Array.from(container.querySelectorAll('[data-state]')).map((e) => e.getAttribute('data-state'));
    expect(states).toEqual(['loading', 'empty', 'error', 'unavailable']);
    expect(screen.getByText('Registry unavailable')).toBeInTheDocument();
    expect(screen.getByText(/none is inferred/)).toBeInTheDocument();
    expect(screen.getByText('corr-1')).toBeInTheDocument();
  });
});
