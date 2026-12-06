import { describe, expect, it, beforeEach, vi } from 'vitest';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { App } from '../App';
import type { FixtureScenario } from '../data/adapters/types';
import { SECTIONS, isDeveloped } from '../app/sections';

// jsdom has no canvas: the Cytoscape renderer is replaced by a labelled stub. Graph rendering itself
// is covered by the A02 Playwright suite in a real browser.
vi.mock('../components/forensic/GraphCanvas', async () => {
  const { forwardRef } = await import('react');
  return {
    GraphCanvas: forwardRef(function Stub(props: { nodes: readonly { id: string }[]; label: string; onSelect: (id: string) => void }, _ref) {
      return <div role="img" aria-label={props.label} data-testid="graph-canvas" data-graph-status="ready" data-node-count={props.nodes.length} />;
    }),
  };
});

function renderAt(hash: string, opts: { actor?: string; tenant?: string; scenario?: FixtureScenario } = {}) {
  window.location.hash = hash;
  if (opts.actor) sessionStorage.setItem('vt.actor', opts.actor);
  if (opts.tenant) sessionStorage.setItem('vt.tenant', opts.tenant);
  return render(<App latencyMs={0} initialScenario={opts.scenario ?? 'nominal'} />);
}
async function settled() {
  await waitFor(() => expect(document.querySelector('[data-state="loading"]')).toBeNull());
}
async function axeViolations() {
  const r = await axe.run(document.body, { rules: { 'color-contrast': { enabled: false }, region: { enabled: false } } });
  return r.violations.map((v) => `${v.id}: ${v.nodes.length}`);
}

beforeEach(() => {
  sessionStorage.clear();
  document.documentElement.className = '';
  delete (window as unknown as { __xss?: number }).__xss;
});

describe('A02 navigation', () => {
  // A03 (CLAUDE.A03): DASH-06..09 joined the developed set (A02 value: eight developed, eight planned).
  it('has sixteen developed and zero planned sections, all sixteen canonical entries retained', () => {
    // A04 (CLAUDE.A04): DASH-10, 11, 12 and 16 joined the developed list (A03 value: twelve developed, four planned).
    expect(SECTIONS).toHaveLength(16);
    expect(SECTIONS.filter(isDeveloped).map((s) => s.id)).toEqual(SECTIONS.map((s) => s.id));
    expect(SECTIONS.filter((s) => !isDeveloped(s))).toHaveLength(0);
    expect(SECTIONS.filter((s) => s.stage === 'A02').map((s) => s.name)).toEqual(['Evidence Vault', 'Evidence Provenance', 'Chain of Custody', 'Incident Management']);
  });
  it('locks Vault, Provenance and Custody for the SOC manager in the sidebar, matching the canonical matrix', async () => {
    renderAt('#/command');
    await settled();
    const nav = screen.getAllByRole('navigation', { name: 'Dashboard sections' })[0]!;
    for (const id of ['DASH-02', 'DASH-03', 'DASH-04']) expect(within(nav.querySelector(`[data-section="${id}"]`) as HTMLElement).getByText('(outside simulated role scope)')).toBeInTheDocument();
    expect(within(nav.querySelector('[data-section="DASH-05"]') as HTMLElement).queryByText('(outside simulated role scope)')).toBeNull();
  });
});

describe('DASH-02 Evidence Vault', () => {
  it('lists exact evidence versions with separate integrity, authenticity and external-commitment dispositions', async () => {
    renderAt('#/evidence-vault?version=all&q=000310', { actor: 'ACT-FORENSIC' });
    await settled();
    const rows = screen.getAllByRole('row').slice(1);
    expect(rows.map((r) => r.querySelector('[data-evidence-link]')?.getAttribute('data-evidence-link'))).toEqual(expect.arrayContaining(['EV-SYN-000310@2', 'EV-SYN-000310@3']));
    const v2 = rows.find((r) => r.querySelector('[data-evidence-link="EV-SYN-000310@2"]'))!;
    expect(within(v2).getByText('Failed — invalid')).toBeInTheDocument();
    expect(within(v2).getAllByText('Unresolved').length).toBeGreaterThan(0);
    expect(within(v2).queryByText('Valid for declared scope')).toBeNull();
  });
  it('detail shows distinct digests, per-dimension dispositions, fixture basis and the claim-separation note', async () => {
    renderAt('#/evidence-vault/EV-SYN-000310?v=3', { actor: 'ACT-FORENSIC' });
    await settled();
    expect(screen.getByTestId('claim-separation')).toHaveTextContent(/factual correctness are separate claims/);
    const dims = Object.fromEntries([...document.querySelectorAll('[data-dimension]')].map((d) => [d.getAttribute('data-dimension'), d.getAttribute('data-disposition')]));
    expect(dims).toMatchObject({ INTEGRITY: 'VALID_FOR_DECLARED_SCOPE', AUTHENTICITY: 'FAILED_UNTRUSTED', EXTERNAL_COMMITMENT: 'UNRESOLVED' });
    expect(screen.getAllByText('Fixture-declared').length).toBeGreaterThan(3);
    await userEvent.click(screen.getByRole('tab', { name: /Digests/ }));
    const kinds = [...document.querySelectorAll('[data-digest]')].map((d) => d.getAttribute('data-digest'));
    expect(new Set(kinds).size).toBe(kinds.length);
    expect(kinds).toEqual(expect.arrayContaining(['ORIGINAL_BYTES', 'CANONICAL_MANIFEST', 'REGISTRY_COMMITMENT']));
    await userEvent.click(screen.getByRole('tab', { name: 'Proof references' }));
    expect(screen.getAllByText(/placeholder/i).length).toBeGreaterThan(0);
    expect(document.body.textContent).toMatch(/TAR-SYN-[^ ]* · logical v\d+/);
  });
  it('version links keep versions separate and the back link preserves list filters', async () => {
    renderAt('#/evidence-vault/EV-SYN-000310?v=2&q=000310&version=all', { actor: 'ACT-FORENSIC' });
    await settled();
    expect(document.querySelector('[data-evidence="EV-SYN-000310@2"]')).not.toBeNull();
    expect(screen.getByRole('link', { name: /Back to vault/ }).getAttribute('href')).toBe('#/evidence-vault?q=000310&version=all');
    expect(screen.getByRole('link', { name: 'v3' }).getAttribute('href')).toContain('v=3');
  });
  it('renders untrusted preview text as text (no script or handler execution)', async () => {
    renderAt('#/evidence-vault/EV-SYN-000901?v=1', { actor: 'ACT-FORENSIC' });
    await settled();
    await userEvent.click(screen.getByRole('tab', { name: 'Preview' }));
    expect(screen.getByTestId('evidence-preview').textContent).toContain('<script>window.__xss=1</script>');
    expect(document.querySelector('[data-testid="evidence-preview"] img, [data-testid="evidence-preview"] script')).toBeNull();
    expect((window as unknown as { __xss?: number }).__xss).toBeUndefined();
  });
  it('malformed tokens render as "Unrecognised value", never as success', async () => {
    renderAt('#/evidence-vault/EV-SYN-000907', { actor: 'ACT-FORENSIC' });
    await settled();
    expect(screen.getAllByText('Unrecognised value').length).toBeGreaterThanOrEqual(3);
    expect(document.querySelector('[data-dimension="INTEGRITY"]')!.getAttribute('data-disposition')).toBe('UNRESOLVED');
  });
  it('foreign, missing and malformed evidence IDs show the same denied state (no existence leak)', async () => {
    const texts: string[] = [];
    for (const id of ['EV-SYN-B00001', 'EV-SYN-999999', 'zz']) {
      const v = renderAt(`#/evidence-vault/${id}`, { actor: 'ACT-FORENSIC' });
      await settled();
      texts.push(v.container.querySelector('main')!.textContent!.replace(id, '<ID>'));
      v.unmount();
    }
    expect(new Set(texts).size).toBe(1);
    expect(texts[0]).toMatch(/Not available in your current scope/);
  });
  it('simulated legal-hold request records SIM-REQ only for a granted role and changes nothing', async () => {
    renderAt('#/evidence-vault/EV-SYN-000310?v=3', { actor: 'ACT-CUSTODIAN' });
    await settled();
    await userEvent.click(screen.getByRole('button', { name: 'Request legal hold' }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.type(within(dialog).getByLabelText(/Purpose/), 'Preserve for litigation review');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Record simulated request' }));
    expect(await screen.findByText(/Simulated request SIM-REQ-\d{4} recorded/)).toBeInTheDocument();
    expect(screen.getAllByText('Retained').length + screen.queryAllByText('Legal hold').length).toBeGreaterThan(0);
  });
  it('has no axe violations on list and detail', async () => {
    const v = renderAt('#/evidence-vault', { actor: 'ACT-FORENSIC' });
    await settled();
    expect(await axeViolations()).toEqual([]);
    v.unmount();
    renderAt('#/evidence-vault/EV-SYN-000310?v=2', { actor: 'ACT-FORENSIC' });
    await settled();
    expect(await axeViolations()).toEqual([]);
  });
});

describe('DASH-03 Evidence Provenance', () => {
  it('lists incident, structural and scale projections', async () => {
    renderAt('#/evidence-provenance', { actor: 'ACT-FORENSIC' });
    await settled();
    const ids = [...document.querySelectorAll('[data-projection-link]')].map((a) => a.getAttribute('data-projection-link'));
    expect(ids).toEqual(expect.arrayContaining(['incident:INC-SYN-0007', 'case:missing-parent', 'case:forbidden-cycle', 'case:cross-scope', 'case:truncated', 'scale:1000']));
    expect(ids).toHaveLength(1 + 11 + 5);
  });
  it('shows ancestors highlight with completeness, and node detail with distinct support statuses', async () => {
    renderAt('#/evidence-provenance?projection=incident:INC-SYN-0007&node=EV-SYN-000420@1&mode=ancestors', { actor: 'ACT-FORENSIC' });
    await settled();
    await waitFor(() => expect(screen.getByTestId('graph-canvas')).toBeInTheDocument());
    expect(screen.getByTestId('analysis-summary').getAttribute('data-analysis-completeness')).toBe('COMPLETE');
    const detail = screen.getByTestId('node-detail');
    expect(within(detail).getByText('Conflicted')).toBeInTheDocument();
    expect(within(detail).getAllByText('Evidence-supported').length).toBeGreaterThan(0);
    expect(within(detail).getByRole('region', { name: 'Conflicts' })).toHaveTextContent(/CNF-SYN-0420.*Both claims are preserved/);
  });
  it('flags missing parents, forbidden cycles, identity conflicts and truncation as PARTIAL', async () => {
    for (const [id, text] of [['case:missing-parent', /references missing target/], ['case:forbidden-cycle', /Forbidden cycle on derived_from/], ['case:identity-conflict', /Identity conflict on/]] as const) {
      const v = renderAt(`#/evidence-provenance?projection=${id}`, { actor: 'ACT-FORENSIC' });
      await settled();
      expect(screen.getByTestId('projection-status').getAttribute('data-completeness')).toBe('PARTIAL');
      expect(screen.getByTestId('validation-issues')).toHaveTextContent(text);
      v.unmount();
    }
    renderAt('#/evidence-provenance?projection=case:truncated', { actor: 'ACT-FORENSIC' });
    await settled();
    expect(screen.getByTestId('projection-status')).toHaveTextContent(/Fan-out limit reached/);
  });
  it('accessible table: lists relationships and selecting a node from it updates the selection', async () => {
    renderAt('#/evidence-provenance?projection=case:multiple-paths&view=table', { actor: 'ACT-FORENSIC' });
    await settled();
    const table = screen.getByTestId('graph-table-view');
    expect(within(table).getByRole('table', { name: /Relationships \(4 shown of 4\)/ })).toBeInTheDocument();
    await userEvent.click(within(table).getAllByRole('button', { name: 'D-OUT' })[0]!);
    await waitFor(() => expect(screen.getByTestId('node-detail').getAttribute('data-node')).toBe('D-OUT'));
    expect(window.location.hash).toContain('node=D-OUT');
  });
  it('dependency paths and depth budget are reflected in the analysis summary', async () => {
    renderAt('#/evidence-provenance?projection=case:deep-chain&node=DC-39&mode=ancestors', { actor: 'ACT-FORENSIC' });
    await settled();
    expect(screen.getByTestId('analysis-summary').getAttribute('data-analysis-completeness')).toBe('PARTIAL');
    expect(screen.getByTestId('analysis-summary')).toHaveTextContent('depth limit 8');
  });
  it('scale 1,600 is drawn at the render bound and labelled PARTIAL', async () => {
    renderAt('#/evidence-provenance?projection=scale:1600', { actor: 'ACT-FORENSIC' });
    await settled();
    await waitFor(() => expect(screen.getByTestId('graph-canvas').getAttribute('data-node-count')).toBe('1200'));
    expect(screen.getByTestId('projection-status')).toHaveTextContent('Render bound: 400 node(s) not drawn');
  });
  it('an unknown or malformed projection ID is denied without disclosure; a requested invisible node is reported neutrally', async () => {
    const v = renderAt('#/evidence-provenance?projection=case:nope', { actor: 'ACT-FORENSIC' });
    await settled();
    expect(screen.getByText('Not available in your current scope')).toBeInTheDocument();
    v.unmount();
    renderAt('#/evidence-provenance?projection=case:cross-scope&node=SOMETHING-ELSE', { actor: 'ACT-FORENSIC' });
    await settled();
    expect(screen.getByText('Requested node not visible')).toBeInTheDocument();
  });
  it('relationship detail: deep link shows support, dispute and conflict; table inspect selects an edge; endpoints switch to node selection', async () => {
    renderAt('#/evidence-provenance?projection=incident:INC-SYN-0007&edge=EDG-SYN-00002', { actor: 'ACT-FORENSIC' });
    await settled();
    const d = screen.getByTestId('edge-detail');
    expect(d.getAttribute('data-edge')).toBe('EDG-SYN-00002');
    expect(d.querySelector('[data-token]')?.getAttribute('data-token')).toBe('CONFLICTED');
    expect(d).toHaveTextContent('CNF-SYN-0420');
    expect(d).toHaveTextContent('Asserted by');
    expect(d).toHaveTextContent('SVC-SYN-ML-1');
    expect(d).toHaveTextContent('does not make a relationship verified');
    expect(screen.queryByTestId('node-detail')).toBeNull();
    await userEvent.click(within(d).getByRole('button', { name: 'EV-SYN-000420@1' }));
    await waitFor(() => expect(screen.getByTestId('node-detail').getAttribute('data-node')).toBe('EV-SYN-000420@1'));
    expect(screen.queryByTestId('edge-detail')).toBeNull();
    expect(window.location.hash).not.toContain('edge=');
    await userEvent.click(within(screen.getByTestId('node-detail')).getAllByRole('button', { name: /\(inspect relationship EDG-SYN-\d+\)$/ })[0]!);
    await waitFor(() => expect(screen.getByTestId('edge-detail')).toBeInTheDocument());
    expect(window.location.hash).toContain('edge=EDG-SYN-');
    expect(window.location.hash).not.toContain('node=');
  });
  it('an unknown relationship ID is reported neutrally', async () => {
    renderAt('#/evidence-provenance?projection=incident:INC-SYN-0007&edge=EDG-NOPE', { actor: 'ACT-FORENSIC' });
    await settled();
    expect(screen.getByText('Requested relationship not visible')).toBeInTheDocument();
    expect(screen.queryByTestId('edge-detail')).toBeNull();
  });
  it('has no axe violations in graph and table views', async () => {
    const v = renderAt('#/evidence-provenance?projection=incident:INC-SYN-0007&node=EV-SYN-000310@2', { actor: 'ACT-FORENSIC' });
    await settled();
    expect(await axeViolations()).toEqual([]);
    v.unmount();
    renderAt('#/evidence-provenance?projection=incident:INC-SYN-0007&view=table', { actor: 'ACT-FORENSIC' });
    await settled();
    expect(await axeViolations()).toEqual([]);
  });
});

describe('DASH-04 Chain of Custody', () => {
  it('shows broken continuity with the missing predecessor and the signature basis', async () => {
    renderAt('#/chain-of-custody/EV-SYN-000420?v=1', { actor: 'ACT-CUSTODIAN' });
    await settled();
    expect(document.querySelector('[data-continuity]')!.getAttribute('data-continuity')).toBe('BROKEN');
    expect(document.querySelector('[data-link="MISSING_PREDECESSOR"]')).not.toBeNull();
    expect(screen.getAllByText('Fixture-declared').length).toBeGreaterThan(0);
  });
  it('preserves disputed parallel claims and never infers receipt', async () => {
    renderAt('#/chain-of-custody/EV-SYN-000901?v=1', { actor: 'ACT-CUSTODIAN' });
    await settled();
    expect(document.querySelector('[data-continuity]')!.getAttribute('data-continuity')).toBe('DISPUTED');
    expect(document.querySelectorAll('[data-link="PARALLEL_CLAIM"]')).toHaveLength(2);
    expect(screen.getByText(/Receipt not observed — not inferred from release/)).toBeInTheDocument();
  });
  it('blocks the proposer from approving their own proposed transfer (SoD) and explains why', async () => {
    renderAt('#/chain-of-custody/EV-SYN-000906?v=1', { actor: 'ACT-CUSTODIAN' });
    await settled();
    await userEvent.click(within(document.querySelector('[data-event="CUS-SYN-0906-1-03"]') as HTMLElement).getByRole('button'));
    const approve = screen.getByRole('button', { name: /Approve proposed action/ });
    expect(approve).toHaveAttribute('aria-disabled', 'true');
    expect(document.body.textContent).toMatch(/Separation of duties/);
  });
  it('filters timelines by action and recipient type and keeps filters on return', async () => {
    renderAt('#/chain-of-custody?recipient=EXTERNAL_VERIFIER', { actor: 'ACT-CUSTODIAN' });
    await settled();
    const links = [...document.querySelectorAll('[data-custody-link]')].map((a) => a.getAttribute('data-custody-link'));
    expect(links).toEqual(['EV-SYN-000310@3']);
    expect(document.querySelector('[data-custody-link]')!.getAttribute('href')).toContain('recipient=EXTERNAL_VERIFIER');
  });
  it('has no axe violations', async () => {
    renderAt('#/chain-of-custody/EV-SYN-000904?v=1', { actor: 'ACT-CUSTODIAN' });
    await settled();
    expect(await axeViolations()).toEqual([]);
  });
});

describe('DASH-05 Incident Management', () => {
  it('shows severity and operational risk as separate axes from trust', async () => {
    renderAt('#/incident-management', { actor: 'ACT-SOC-MANAGER' });
    await settled();
    const row = screen.getAllByRole('row').find((r) => r.querySelector('[data-incident-link="INC-SYN-0007"]'))!;
    expect(row.querySelector('[data-severity="HIGH"]')).not.toBeNull();
    expect(row.querySelector('[data-risk="HIGH"]')).not.toBeNull();
    expect(row.querySelector('[data-token="TRIAGE"]')).not.toBeNull();
  });
  it('offers only SM-09 transitions; SoD blocks approving a self-submitted review', async () => {
    renderAt('#/incident-management/INC-SYN-0009', { actor: 'ACT-SOC-MANAGER' });
    await settled();
    await userEvent.click(screen.getByRole('tab', { name: 'Review & transitions' }));
    const items = [...document.querySelectorAll('[data-transition]')];
    expect(items.map((i) => i.getAttribute('data-transition'))).toEqual(['REVIEW->CLOSED', 'REVIEW->INVESTIGATING', 'REVIEW->HOLD']);
    expect(items.every((i) => i.getAttribute('data-allowed') === 'false')).toBe(true);
  });
  it('allows a different reviewer to request closure; state stays REVIEW (simulated only)', async () => {
    renderAt('#/incident-management/INC-SYN-0008', { actor: 'ACT-SOC-MANAGER' });
    await settled();
    await userEvent.click(screen.getByRole('tab', { name: 'Review & transitions' }));
    const close = document.querySelector('[data-transition="REVIEW->CLOSED"]') as HTMLElement;
    expect(close.getAttribute('data-allowed')).toBe('true');
    await userEvent.click(within(close).getByRole('button', { name: 'Request transition' }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.type(within(dialog).getByLabelText(/Purpose/), 'Findings reviewed and accepted');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Record simulated request' }));
    expect(await screen.findByText(/Simulated request SIM-REQ-\d{4} recorded/)).toBeInTheDocument();
    expect(document.querySelector('[data-incident] [data-token="REVIEW"]')).not.toBeNull();
  });
  it('unrecognised incident state offers no transition; untrusted title renders as text', async () => {
    renderAt('#/incident-management/INC-SYN-0012', { actor: 'ACT-SOC-MANAGER' });
    await settled();
    expect(screen.getAllByText(/<img src=x onerror=/).length).toBeGreaterThan(0);
    expect(document.querySelector('main img')).toBeNull();
    await userEvent.click(screen.getByRole('tab', { name: 'Review & transitions' }));
    expect(screen.getByText('Unrecognised incident state')).toBeInTheDocument();
    expect((window as unknown as { __xss?: number }).__xss).toBeUndefined();
  });
  it('missing-evidence tab shows SM-06 states and states that a gap is not proof of deletion', async () => {
    renderAt('#/incident-management/INC-SYN-0006', { actor: 'ACT-SOC-MANAGER' });
    await settled();
    await userEvent.click(screen.getByRole('tab', { name: /Missing evidence/ }));
    const list = screen.getByTestId('gap-list');
    expect(list).toHaveTextContent('does not prove deletion');
    for (const s of ['PENDING', 'DELAYED_RESOLVED', 'UNKNOWN', 'CONFIRMED_OBSERVABLE', 'REOPENED', 'CLOSED_SCOPE']) expect(list.querySelector(`[data-token="${s}"]`)).not.toBeNull();
  });
  it('stale case version is flagged; findings with model context are marked informational', async () => {
    const v = renderAt('#/incident-management/INC-SYN-0011', { actor: 'ACT-SOC-MANAGER' });
    await settled();
    expect(screen.getByText('Stale case version')).toBeInTheDocument();
    v.unmount();
    renderAt('#/incident-management/INC-SYN-0007', { actor: 'ACT-SOC-MANAGER' });
    await settled();
    await userEvent.click(screen.getByRole('tab', { name: /Findings/ }));
    expect(screen.getByText(/informational only/)).toBeInTheDocument();
  });
  it('a case outside the role’s assignment is denied like a missing one', async () => {
    const texts: string[] = [];
    for (const id of ['INC-SYN-0006', 'INC-SYN-9999', 'INC-SYN-B001']) {
      const v = renderAt(`#/incident-management/${id}`, { actor: 'ACT-INCIDENT' });
      await settled();
      texts.push(v.container.querySelector('main')!.textContent!.replace(id, '<ID>'));
      v.unmount();
    }
    expect(new Set(texts).size).toBe(1);
  });
  it('has no axe violations on list and detail', async () => {
    const v = renderAt('#/incident-management', { actor: 'ACT-SOC-MANAGER' });
    await settled();
    expect(await axeViolations()).toEqual([]);
    v.unmount();
    renderAt('#/incident-management/INC-SYN-0007', { actor: 'ACT-SOC-MANAGER' });
    await settled();
    expect(await axeViolations()).toEqual([]);
  });
});

describe('A02 view states', () => {
  it.each(['error', 'unavailable', 'empty', 'partial'] as const)('renders the %s state for every A02 section', async (scenario) => {
    for (const [hash, actor] of [['#/evidence-vault', 'ACT-FORENSIC'], ['#/evidence-provenance?projection=case:valid-derivation', 'ACT-FORENSIC'], ['#/chain-of-custody/EV-SYN-000310?v=3', 'ACT-CUSTODIAN'], ['#/incident-management/INC-SYN-0007', 'ACT-SOC-MANAGER']] as const) {
      const v = renderAt(hash, { actor, scenario });
      await settled();
      const main = v.container.querySelector('main')!;
      if (scenario === 'error') expect(main.textContent).toMatch(/could not be loaded/);
      if (scenario === 'unavailable') expect(main.textContent).toMatch(/unavailable/i);
      if (scenario === 'empty') expect(main.textContent).toMatch(/No results|No permitted/);
      if (scenario === 'partial' && !hash.includes('evidence-vault?')) expect(main.querySelector('[data-state-root="partial"], [data-state="ready"]')).not.toBeNull();
      v.unmount();
      await act(async () => {});
    }
  });
});
