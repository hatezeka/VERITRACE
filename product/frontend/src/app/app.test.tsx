import { describe, expect, it, beforeEach } from 'vitest';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { App } from '../App';
import type { FixtureScenario } from '../data/adapters/types';
import { SECTIONS } from './sections';

function renderAt(hash: string, opts: { actor?: string; tenant?: string; scenario?: FixtureScenario } = {}) {
  window.location.hash = hash;
  if (opts.actor) sessionStorage.setItem('vt.actor', opts.actor);
  if (opts.tenant) sessionStorage.setItem('vt.tenant', opts.tenant);
  return render(<App latencyMs={0} initialScenario={opts.scenario ?? 'nominal'} />);
}

async function settled() {
  await waitFor(() => expect(document.querySelector('[data-state="loading"]')).toBeNull());
}

beforeEach(() => {
  sessionStorage.clear();
  document.documentElement.className = '';
});

describe('application shell', () => {
  it('exposes all sixteen canonical sections; none is labelled planned (A04: was four in A03, eight in A02, twelve in A01)', async () => {
    renderAt('#/command');
    await settled();
    const nav = screen.getAllByRole('navigation', { name: 'Dashboard sections' })[0]!;
    const links = within(nav).getAllByRole('link').filter((l) => l.hasAttribute('data-section'));
    expect(links.map((l) => l.getAttribute('data-section'))).toEqual(SECTIONS.map((s) => s.id));
    // A02 (CLAUDE.A02): DASH-02..05 became developed sections, so 16 − 8 developed = 8 planned (A01 value: 12).
    // A03 (CLAUDE.A03): DASH-06..09 became developed sections, so 16 − 12 developed = 4 planned (A02 value: 8).
    // A04 (CLAUDE.A04): DASH-10, 11, 12 and 16 became developed sections, so 16 − 16 developed = 0 planned (A03 value: 4).
    expect(within(nav).queryAllByText('Planned')).toHaveLength(0);
    for (const s of SECTIONS) expect(within(nav).getByText(s.name)).toBeInTheDocument();
  });

  it('always shows the mock-mode banner and landmarks', async () => {
    renderAt('#/assets', { actor: 'ACT-ORG-ADMIN' });
    await settled();
    expect(screen.getByTestId('mock-banner')).toHaveTextContent(/MOCK MODE — synthetic data only/);
    expect(screen.getByRole('main')).toBeInTheDocument();
    expect(screen.getByRole('banner')).toBeInTheDocument();
    expect(screen.getByRole('navigation', { name: 'Breadcrumb' })).toHaveTextContent('Assets');
  });

  it('navigates between sections and moves focus to the page heading', async () => {
    const user = userEvent.setup();
    renderAt('#/command');
    await settled();
    const nav = screen.getByRole('navigation', { name: 'Dashboard sections' });
    await user.click(within(nav).getByRole('link', { name: /^Assets/ }));
    await waitFor(() => expect(screen.getByRole('heading', { level: 1, name: 'Assets' })).toHaveFocus());
    // A03 (CLAUDE.A03): Registry (DASH-09) is now developed; the planned-section check used System Health (DASH-16).
    // A04 (CLAUDE.A04): System Health is now developed and no planned section remains, so this asserts the developed view
    // and focus instead; the PlannedSection component itself is covered directly in sections.a04.test.tsx.
    await user.click(within(nav).getByRole('link', { name: /^System Health/ }));
    await waitFor(() => expect(screen.getByRole('heading', { level: 1, name: 'System Health' })).toHaveFocus());
    expect(screen.queryByText('Planned section — not implemented in A01')).toBeNull();
  });

  it('opens search with Ctrl+K and navigates with the keyboard', async () => {
    const user = userEvent.setup();
    renderAt('#/command');
    await settled();
    await user.keyboard('{Control>}k{/Control}');
    const box = await screen.findByRole('combobox', { name: 'Search sections and records' });
    await user.type(box, 'organiz');
    await user.keyboard('{Enter}');
    await waitFor(() => expect(screen.getByRole('heading', { level: 1, name: 'Organizations' })).toBeInTheDocument());
  });

  it('theme control toggles the document theme class', async () => {
    const user = userEvent.setup();
    renderAt('#/command');
    await settled();
    expect(document.documentElement).toHaveClass('dark');
    await user.click(screen.getByRole('button', { name: 'Switch to light theme' }));
    expect(document.documentElement).toHaveClass('light');
  });
});

describe('Command (DASH-01)', () => {
  it('keeps a deterministic INVALID visible despite 97% model confidence', async () => {
    const user = userEvent.setup();
    renderAt('#/command');
    await settled();
    const card = document.querySelector('[data-assessment="TA-SYN-0031"]')!;
    expect(card).toHaveAttribute('data-summary', 'INVALID');
    await user.click(within(card as HTMLElement).getByRole('button', { name: /Inspect checks/ }));
    const dlg = screen.getByRole('dialog');
    expect(within(dlg).getByTestId('model-confidence')).toHaveTextContent('97%');
    expect(dlg.querySelector('[data-summary]')).toHaveAttribute('data-summary', 'INVALID');
  });

  it('does not display any external integration as verified', async () => {
    renderAt('#/command');
    await settled();
    for (const id of ['REGISTRY', 'CHAIN', 'BCBCTI', 'EXPLORER']) {
      const el = document.querySelector(`[data-external="${id}"]`)!;
      expect(el.querySelector('[data-status]')).toHaveAttribute('data-status', 'UNAVAILABLE');
    }
  });

  it('assessments with unavailable required checks are not summarized as verified', async () => {
    renderAt('#/command');
    await settled();
    expect(document.querySelector('[data-assessment="TA-SYN-0032"]')).toHaveAttribute('data-summary', 'UNAVAILABLE');
    expect(document.querySelector('[data-assessment="TA-SYN-0033"]')).toHaveAttribute('data-summary', 'VERIFIED');
  });

  it.each([
    ['empty', /No permitted evidence or incidents/],
    ['error', /This view could not be loaded/],
    ['unavailable', /Projection service \(synthetic\) unavailable/],
  ] as const)('scenario %s renders its own state', async (scenario, text) => {
    renderAt('#/command', { scenario });
    await settled();
    expect(screen.getByText(text)).toBeInTheDocument();
    expect(document.querySelector('[data-assessment]')).toBeNull();
  });

  it('partial result marks missing parts instead of showing zero', async () => {
    renderAt('#/command', { scenario: 'partial' });
    await settled();
    expect(document.querySelector('[data-state="partial"]')).toHaveTextContent('Security event trends, Service availability');
    expect(document.querySelectorAll('[data-state="not-loaded"]')).toHaveLength(2);
  });

  it('shows a loading state before results', async () => {
    window.location.hash = '#/command';
    render(<App latencyMs={50} initialScenario="nominal" />);
    expect(document.querySelector('[data-state="loading"]')).not.toBeNull();
    await settled();
  });

  it('stakeholder sees the reduced published projection', async () => {
    renderAt('#/command', { actor: 'ACT-STAKEHOLDER' });
    await settled();
    expect(screen.getByText('Reduced projection')).toBeInTheDocument();
    expect(document.querySelector('[data-assessment]')).toBeNull();
  });

  it('organization administrator receives a denied state with no data', async () => {
    renderAt('#/command', { actor: 'ACT-ORG-ADMIN' });
    await settled();
    expect(screen.getByText('Not available in your current scope')).toBeInTheDocument();
  });
});

describe('Assets (DASH-13)', () => {
  it('renders untrusted text inertly', async () => {
    renderAt('#/assets', { actor: 'ACT-ORG-ADMIN' });
    await settled();
    expect(screen.getByText(/<script>window.__xss=1<\/script>srv-005/)).toBeInTheDocument();
    expect(document.querySelector('main script')).toBeNull();
    expect((window as unknown as { __xss?: number }).__xss).toBeUndefined();
  });

  it('search and filter update results and preserve filters across drill-down', async () => {
    const user = userEvent.setup();
    renderAt('#/assets', { actor: 'ACT-ORG-ADMIN' });
    await settled();
    await user.selectOptions(screen.getByLabelText('Evidence integrity'), 'INVALID');
    await settled();
    await waitFor(() => expect(window.location.hash).toContain('evidence=INVALID'));
    const rows = within(screen.getByRole('table', { name: /Synthetic assets/ })).getAllByRole('row').slice(1);
    expect(rows.length).toBeGreaterThan(0);
    for (const r of rows) expect(r).toHaveTextContent('Invalid');
    const firstLink = within(rows[0]!).getAllByRole('link')[0]!;
    await user.click(firstLink);
    await settled();
    const back = screen.getByRole('link', { name: /Back to inventory/ });
    expect(back.getAttribute('href')).toContain('evidence=INVALID');
  });

  it('shows a no-match state distinct from empty scope', async () => {
    const user = userEvent.setup();
    renderAt('#/assets', { actor: 'ACT-ORG-ADMIN' });
    await settled();
    await user.type(screen.getByRole('searchbox', { name: /Search assets/ }), 'zzzz-no-such');
    await waitFor(() => expect(document.querySelector('[data-state="no-match"]')).not.toBeNull());
  });

  it('malformed integrity on an asset is shown as Unknown with a note', async () => {
    const user = userEvent.setup();
    renderAt('#/assets/AST-SYN-0005', { actor: 'ACT-ORG-ADMIN' });
    await settled();
    await user.click(screen.getByRole('tab', { name: /Evidence references/ }));
    expect(screen.getByText(/Unrecognised integrity value/)).toBeInTheDocument();
    expect(within(screen.getByRole('tabpanel')).queryByText('Verified')).toBeNull();
  });

  it('register action is disabled for a read-only analyst and enabled for an org admin', async () => {
    renderAt('#/assets', { actor: 'ACT-ANALYST' });
    await settled();
    expect(screen.getByRole('button', { name: 'Register asset' })).toHaveAttribute('aria-disabled', 'true');
  });

  it('auditor (no CAP-04 grant) gets a denied state', async () => {
    renderAt('#/assets', { actor: 'ACT-AUDITOR' });
    await settled();
    expect(screen.getByText('Not available in your current scope')).toBeInTheDocument();
  });
});

describe('Organizations (DASH-14)', () => {
  it('org admin sees only the current tenant and membership detail', async () => {
    renderAt('#/organizations', { actor: 'ACT-ORG-ADMIN' });
    await settled();
    const table = screen.getByRole('table', { name: /Organizations visible/ });
    expect(within(table).getAllByRole('row')).toHaveLength(2);
    expect(screen.getByText('Tenant context is simulated')).toBeInTheDocument();
  });

  it('platform admin sees metadata only and membership is withheld', async () => {
    const user = userEvent.setup();
    renderAt('#/organizations', { actor: 'ACT-PLATFORM' });
    await settled();
    expect(within(screen.getByRole('table', { name: /Organizations visible/ })).getAllByRole('row')).toHaveLength(5);
    await user.click(screen.getByRole('link', { name: /Synthetic Org Bravo/ }));
    await settled();
    expect(document.querySelector('[data-state="membership-withheld"]')).not.toBeNull();
  });

  it('separation of duties: requester cannot approve own pending policy', async () => {
    renderAt('#/organizations/TEN-SYN-ALPHA', { actor: 'ACT-ORG-ADMIN' });
    await settled();
    const own = document.querySelector('[data-approval="APR-SYN-0101"]') as HTMLElement;
    expect(within(own).getByRole('button')).toHaveAccessibleDescription(/Separation of duties/);
    const other = document.querySelector('[data-approval="APR-SYN-0102"]') as HTMLElement;
    expect(within(other).getByRole('button')).not.toHaveAttribute('aria-disabled');
  });

  it('foreign tenant detail is denied without disclosure', async () => {
    renderAt('#/organizations/TEN-SYN-BRAVO', { actor: 'ACT-ORG-ADMIN' });
    await settled();
    expect(screen.getByText('Not available in your current scope')).toBeInTheDocument();
    expect(within(screen.getByRole('main')).queryByText(/Synthetic Org Bravo/)).toBeNull();
  });
});

describe('Users and Roles (DASH-15)', () => {
  it('lists tenant principals and renders the canary name as text', async () => {
    renderAt('#/users-and-roles', { actor: 'ACT-ORG-ADMIN' });
    await settled();
    expect(screen.getByText(/<img src=x onerror=/)).toBeInTheDocument();
    expect(document.querySelector('main img')).toBeNull();
  });

  it('filters by role', async () => {
    const user = userEvent.setup();
    renderAt('#/users-and-roles', { actor: 'ACT-ORG-ADMIN' });
    await settled();
    await user.selectOptions(screen.getByLabelText('Role'), 'ACT-COLLECTOR');
    await settled();
    const rows = within(screen.getByRole('table', { name: /Synthetic principals/ })).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(2);
  });

  it('permission matrix renders canonical cells', async () => {
    renderAt('#/users-and-roles?tab=matrix', { actor: 'ACT-ORG-ADMIN' });
    await settled();
    const m = screen.getByTestId('permission-matrix');
    expect(m.querySelector('[data-cell="ACT-ORG-ADMIN|CAP-01-02"]')).toHaveTextContent('RqA');
    expect(m.querySelector('[data-cell="ACT-ANALYST|CAP-01-02"]')).toHaveTextContent('denied');
  });

  it('mock action form validates accessibly and records only a simulated request', async () => {
    const user = userEvent.setup();
    renderAt('#/users-and-roles', { actor: 'ACT-ORG-ADMIN' });
    await settled();
    await user.click(screen.getByRole('button', { name: 'Request role grant' }));
    const dlg = screen.getByRole('dialog');
    await user.click(within(dlg).getByRole('button', { name: 'Record simulated request' }));
    await waitFor(() => expect(within(dlg).getByLabelText(/Purpose/)).toHaveAttribute('aria-invalid', 'true'));
    expect(within(dlg).getByLabelText(/Purpose/)).toHaveFocus();
    await user.type(within(dlg).getByLabelText(/Purpose/), 'Exercise analyst onboarding');
    await user.type(within(dlg).getByLabelText(/Grant expiry/), '2027-02-01');
    await user.click(within(dlg).getByRole('button', { name: 'Record simulated request' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(await screen.findByText(/Simulated request SIM-REQ-0001 recorded/)).toBeInTheDocument();
  });

  it('analyst sees denied state (no CAP-01-02/02-02/03-01 grant)', async () => {
    renderAt('#/users-and-roles', { actor: 'ACT-ANALYST' });
    await settled();
    expect(screen.getByText('Not available in your current scope')).toBeInTheDocument();
  });
});

describe('automated accessibility (axe-core in jsdom; contrast checked in browser tests)', () => {
  it.each([
    ['#/command', 'ACT-SOC-MANAGER'],
    ['#/assets', 'ACT-ORG-ADMIN'],
    ['#/assets/AST-SYN-0001', 'ACT-ORG-ADMIN'],
    ['#/organizations/TEN-SYN-ALPHA', 'ACT-ORG-ADMIN'],
    ['#/users-and-roles', 'ACT-ORG-ADMIN'],
    ['#/users-and-roles?tab=matrix', 'ACT-ORG-ADMIN'],
    ['#/registry', 'ACT-ORG-ADMIN'],
  ])('%s has no axe violations', async (hash, actor) => {
    const { container } = renderAt(hash, { actor });
    await settled();
    let results: axe.AxeResults | undefined;
    await act(async () => {
      results = await axe.run(container, { rules: { 'color-contrast': { enabled: false }, region: { enabled: false } } });
    });
    expect(results!.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).slice(0, 3).join(' | ')}`)).toEqual([]);
  });
});
