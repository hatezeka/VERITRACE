import { describe, expect, it, beforeEach } from 'vitest';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { App } from '../App';
import type { FixtureScenario } from '../data/adapters/types';
import { SECTIONS, isDeveloped } from '../app/sections';
import { SOC_ALERTS } from '../data/adapters/synthetic/a03Fixtures';

function renderAt(hash: string, opts: { actor?: string; tenant?: string; scenario?: FixtureScenario } = {}) {
  window.location.hash = hash;
  if (opts.actor) sessionStorage.setItem('vt.actor', opts.actor);
  if (opts.tenant) sessionStorage.setItem('vt.tenant', opts.tenant);
  return render(<App latencyMs={0} initialScenario={opts.scenario ?? 'nominal'} />);
}
async function settled() {
  await waitFor(() => expect(document.querySelector('[data-state="loading"]')).toBeNull());
  await waitFor(() => expect(screen.queryByText('Loading section')).toBeNull());
}
const xss = () => (window as unknown as { __xss?: number }).__xss;
const attrs = (sel: string, a: string) => [...document.querySelectorAll(sel)].map((e) => e.getAttribute(a));

beforeEach(() => {
  sessionStorage.clear();
  document.documentElement.className = '';
  delete (window as unknown as { __xss?: number }).__xss;
});

describe('A03 canonical mapping', () => {
  it('DASH-06..09 are A03 developed sections; DASH-10, 11, 12, 16 are A04 sections (no planned section remains)', () => {
    expect(SECTIONS.filter((s) => s.stage === 'A03').map((s) => `${s.id} ${s.name}`)).toEqual(['DASH-06 SOC', 'DASH-07 Threat Intelligence', 'DASH-08 Artificial Intelligence', 'DASH-09 Registry']);
    // A04 (CLAUDE.A04): the planned list was ['DASH-10', 'DASH-11', 'DASH-12', 'DASH-16'] in A03; those four are now stage A04.
    expect(SECTIONS.filter((s) => !isDeveloped(s)).map((s) => s.id)).toEqual([]);
    expect(SECTIONS.filter((s) => s.stage === 'A04').map((s) => s.id)).toEqual(['DASH-10', 'DASH-11', 'DASH-12', 'DASH-16']);
  });
});

describe('DASH-06 SOC', () => {
  it('alert list shows synthetic rules, a coverage notice and the synthetic boundary', async () => {
    renderAt('#/soc', { actor: 'ACT-ANALYST' });
    await settled();
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('SOC');
    expect(screen.getByTestId('synthetic-boundary')).toHaveTextContent(/No SOC\/SIEM processing engine is connected/);
    expect(screen.getByTestId('coverage').getAttribute('data-coverage')).toBe('SOURCE_UNAVAILABLE');
    expect(document.body.textContent).toMatch(/RULE-SYN-AUTH-BURST/);
    expect(attrs('[data-testid="view-nav"] a', 'data-view')).toEqual(['alerts', 'events', 'gaps', 'sources']);
  });
  it('a no-match under incomplete coverage is labelled NOT_A_TRUE_NEGATIVE', async () => {
    renderAt('#/soc?q=zzz-no-such', { actor: 'ACT-ANALYST' });
    await settled();
    expect(screen.getByTestId('no-match-kind').getAttribute('data-kind') ?? screen.getByTestId('no-match-kind').textContent).toMatch(/NOT_A_TRUE_NEGATIVE|not a true negative/i);
  });
  it('alert detail: not a finding; trust vector separate from risk; deterministic failure takes precedence', async () => {
    renderAt('#/soc/ALR-SYN-7001', { actor: 'ACT-ANALYST' });
    await settled();
    expect(screen.getByText('An alert is not a finding')).toBeInTheDocument();
    expect(attrs('[data-trust-dim]', 'data-trust-dim')).toEqual(['I', 'A', 'C', 'R', 'Q', 'U']);
    expect(screen.getByTestId('risk-panel')).toBeInTheDocument();
    expect(screen.getByTestId('trust-vector').contains(screen.getByTestId('risk-panel'))).toBe(false);
    // The only mention of a trust score is its explicit negation.
    expect(document.body.textContent).not.toMatch(/(?<!combined )trust score/i);
    expect(document.body.textContent).toMatch(/no combined trust score/);
    const p = screen.getByTestId('deterministic-precedence');
    expect(p.getAttribute('data-gate')).toBe('FAILED');
    expect(p.getAttribute('data-suppressed')).toBe('true');
  });
  it('SM-08 transitions are simulated: the alert state does not change and no action is executed', async () => {
    const before = String(SOC_ALERTS.find((a) => a.id === 'ALR-SYN-7002')!.state);
    renderAt('#/soc/ALR-SYN-7002', { actor: 'ACT-ANALYST' });
    await settled();
    const t = [...document.querySelectorAll('[data-transition]')];
    expect(t.map((x) => x.getAttribute('data-transition'))).toEqual(['TRIAGED->ESCALATED', 'TRIAGED->CLOSED']);
    const esc = t[0] as HTMLElement;
    expect(esc.getAttribute('data-allowed')).toBe('true');
    await userEvent.click(within(esc).getByRole('button', { name: 'Request transition' }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.type(within(dialog).getByLabelText(/Purpose/), 'Escalate for case review');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Record simulated request' }));
    expect(await screen.findByText(/Simulated request SIM-REQ-\d{4} recorded/)).toBeInTheDocument();
    expect(String(SOC_ALERTS.find((a) => a.id === 'ALR-SYN-7002')!.state)).toBe(before);
  });
  it('the incident investigator reads alerts but cannot request transitions', async () => {
    renderAt('#/soc/ALR-SYN-7002', { actor: 'ACT-INCIDENT' });
    await settled();
    expect(attrs('[data-transition]', 'data-allowed').every((a) => a === 'false')).toBe(true);
  });
  it('an unparsed event payload renders as text; the script canary never executes', async () => {
    renderAt('#/soc/EVT-SYN-0022', { actor: 'ACT-ANALYST' });
    await settled();
    expect(screen.getByTestId('raw-payload').textContent).toContain('<script>window.__xss=1</script>');
    expect(document.querySelector('main script')).toBeNull();
    expect(xss()).toBeUndefined();
  });
  it('a malformed alert shows unrecognised values and offers no transition', async () => {
    renderAt('#/soc/ALR-SYN-8099', { actor: 'ACT-ANALYST' });
    await settled();
    expect(screen.getAllByText(/Unrecognised/i).length).toBeGreaterThan(0);
    expect(attrs('[data-transition]', 'data-allowed').filter((a) => a === 'true')).toEqual([]);
  });
  it('a foreign, missing or malformed record is denied identically', async () => {
    const texts: string[] = [];
    for (const id of ['ALR-SYN-B001', 'ALR-SYN-9999', 'XYZ-1']) {
      const v = renderAt(`#/soc/${id}`, { actor: 'ACT-ANALYST' });
      await settled();
      texts.push(v.container.querySelector('main')!.textContent!.replace(id, '<id>'));
      v.unmount();
    }
    expect(new Set(texts).size).toBe(1);
    expect(texts[0]).toMatch(/Not available in your current scope/);
  });
});

describe('DASH-07 Threat Intelligence', () => {
  it('indicators are inert: defanged by default, never links', async () => {
    renderAt('#/threat-intelligence/CTI-SYN-0101?v=2', { actor: 'ACT-CTI' });
    await settled();
    const shown = [...document.querySelectorAll('[data-inert-indicator] [data-display]')];
    expect(shown.length).toBeGreaterThan(0);
    expect(shown.every((s) => s.getAttribute('data-display') === 'defanged')).toBe(true);
    expect([...document.querySelectorAll('main a')].some((a) => (a.getAttribute('href') ?? '').includes('203.0.113'))).toBe(false);
    await userEvent.click(screen.getAllByRole('button', { name: /Show exact/ })[0]!);
    expect(document.querySelector('[data-display="exact"]')!.textContent!.trim()).toBe('203.0.113.45');
  });
  it('preserves version history and shows a historical version as such', async () => {
    renderAt('#/threat-intelligence/CTI-SYN-0101?v=1', { actor: 'ACT-CTI' });
    await settled();
    expect(document.querySelector('[data-cti="CTI-SYN-0101@1"]')).not.toBeNull();
    expect(document.body.textContent).toMatch(/historical|superseded/i);
  });
  it('co-occurrence is not presented as a relationship; quality is a vector without a combined score', async () => {
    renderAt('#/threat-intelligence/CTI-SYN-0101?v=2', { actor: 'ACT-CTI' });
    await settled();
    expect(attrs('[data-relationship]', 'data-relationship')).toContain('CO_OCCURRENCE');
    expect(screen.getByText(/Co-occurrence is not a relationship/)).toBeInTheDocument();
    expect(attrs('[data-factor]', 'data-factor')).toEqual(['PROVENANCE_INTEGRITY', 'FRESHNESS', 'CORROBORATION', 'RELEVANCE', 'RELIABILITY_CONFIDENCE']);
    expect(screen.getByTestId('cti-references').textContent).toMatch(/no live/i);
  });
  it('conflicting claims stay separately attributed', async () => {
    renderAt('#/threat-intelligence/CTI-SYN-0105', { actor: 'ACT-CTI' });
    await settled();
    expect(document.body.textContent).toMatch(/Synthetic external report A/);
    expect(document.body.textContent).toMatch(/Synthetic vendor allow-list C/);
  });
  it('markup in an indicator renders as text', async () => {
    renderAt('#/threat-intelligence/CTI-SYN-0199', { actor: 'ACT-CTI' });
    await settled();
    expect(document.querySelector('main img')).toBeNull();
    expect(xss()).toBeUndefined();
  });
  it('sharing is a separate view: BCBCTI not configured; a fixture VERIFIED binding is refused', async () => {
    renderAt('#/threat-intelligence?view=sharing', { actor: 'ACT-CTI' });
    await settled();
    const panel = screen.getByTestId('sharing-panel');
    expect(panel.textContent).toMatch(/not configured/i);
    expect(panel.querySelector('[data-refused-claim="VERIFIED"]')).not.toBeNull();
    expect(screen.getByTestId('published-findings').textContent).toMatch(/P04\.02\.02/);
  });
  it('the SOC manager has no sharing projection; the sharing view tab is not offered', async () => {
    renderAt('#/threat-intelligence', { actor: 'ACT-SOC-MANAGER' });
    await settled();
    expect(attrs('[data-testid="view-nav"] a', 'data-view')).not.toContain('sharing');
  });
});

describe('DASH-08 Artificial Intelligence (ML, NLP, LLM/RAG as distinct views)', () => {
  it('offers the three views separately for an actor with all three projections', async () => {
    renderAt('#/artificial-intelligence', { actor: 'ACT-ANALYST' });
    await settled();
    expect(attrs('[data-testid="view-nav"] a', 'data-view')).toEqual(['overview', 'ml', 'nlp', 'llm']);
    expect(attrs('[data-availability]', 'data-availability').length).toBe(3);
    expect(document.body.textContent).toMatch(/not presented as equivalent/);
  });
  it('ML: v1 policy is the published default with its defect, never an approved production policy; score is not integrity', async () => {
    renderAt('#/artificial-intelligence/JOB-SYN-ML-0001', { actor: 'ACT-ANALYST' });
    await settled();
    const pol = screen.getByTestId('ml-policy');
    expect(pol.getAttribute('data-policy')).toBe('b01-abstention-v1');
    expect(pol.textContent).toMatch(/D-B01-01/);
    expect(pol.textContent).toMatch(/not an approved production policy/i);
    expect(screen.getByTestId('score-semantics').textContent).toMatch(/CALIBRATED_PROBABILITY/);
    expect(document.body.textContent).toMatch(/ML confidence is not evidence integrity/);
  });
  it('ML: an integrity failure suppresses the model output', async () => {
    renderAt('#/artificial-intelligence/JOB-SYN-ML-0004', { actor: 'ACT-INCIDENT' });
    await settled();
    expect(screen.getByTestId('deterministic-precedence').getAttribute('data-gate')).toBe('FAILED');
    expect(document.body.textContent).toMatch(/INTEGRITY_FAILURE_TAKES_PRECEDENCE/);
  });
  it('NLP: spans render as text with offsets; extraction is not factual verification; instruction-like text is inert', async () => {
    renderAt('#/artificial-intelligence/JOB-SYN-NLP-0001', { actor: 'ACT-CTI' });
    await settled();
    expect(screen.getByTestId('span-text').querySelectorAll('mark').length).toBeGreaterThan(5);
    expect(screen.getByTestId('span-text').textContent).toContain('<script>window.__xss=1</script>');
    expect(xss()).toBeUndefined();
    expect(document.body.textContent).toMatch(/Extraction is not verification/);
  });
  it('NLP: the sentence-boundary limitation is preserved', async () => {
    renderAt('#/artificial-intelligence/JOB-SYN-NLP-0003', { actor: 'ACT-CTI' });
    await settled();
    expect(document.body.textContent).toMatch(/sentence boundar/i);
  });
  it('LLM: model unavailable is shown with no generated text', async () => {
    renderAt('#/artificial-intelligence/JOB-SYN-LLM-0001', { actor: 'ACT-INCIDENT' });
    await settled();
    expect(document.querySelector('[data-llm-generator]')?.getAttribute('data-llm-generator')).toBe('NONE');
    expect(document.querySelectorAll('[data-claim]')).toHaveLength(0);
  });
  it('LLM: the simulated validation fixture is not inference; unsupported claims are identifiable; markup is text', async () => {
    renderAt('#/artificial-intelligence/JOB-SYN-LLM-0003', { actor: 'ACT-INCIDENT' });
    await settled();
    expect(document.querySelector('[data-llm-generator]')?.getAttribute('data-llm-generator')).toBe('SIMULATED_VALIDATION_FIXTURE');
    expect(document.body.textContent).toMatch(/not (a )?genuine LLM/i);
    const unsupported = attrs('[data-claim]', 'data-unsupported').filter((u) => u === 'true').length;
    expect(unsupported).toBeGreaterThan(0);
    expect(screen.getByTestId('unsupported-count').textContent).toBe(String(unsupported));
    expect(document.querySelector('main img')).toBeNull();
    expect(xss()).toBeUndefined();
    expect(screen.getByTestId('citation-semantics').textContent).toMatch(/A valid citation is not proof of semantic claim support/);
  });
  it('LLM: an integrity failure abstains', async () => {
    renderAt('#/artificial-intelligence/JOB-SYN-LLM-0004', { actor: 'ACT-INCIDENT' });
    await settled();
    expect(screen.getByTestId('deterministic-precedence').getAttribute('data-gate')).toBe('FAILED');
    expect(document.body.textContent).toMatch(/Abstained/);
  });
  it('LLM: an unpublished draft is private to its requester and reviewers', async () => {
    renderAt('#/artificial-intelligence/JOB-SYN-LLM-0002', { actor: 'ACT-ANALYST' });
    await settled();
    expect(screen.getByText('Not available in your current scope')).toBeInTheDocument();
  });
  it('the SOC manager sees no NLP view (no CAP-19 grant)', async () => {
    renderAt('#/artificial-intelligence', { actor: 'ACT-SOC-MANAGER' });
    await settled();
    expect(attrs('[data-testid="view-nav"] a', 'data-view')).toEqual(['overview', 'ml', 'llm']);
  });
});

describe('DASH-09 Registry', () => {
  it('a fixture VERIFIED commitment is refused and shown with a note', async () => {
    renderAt('#/registry/REG-SYN-0007', { actor: 'ACT-CUSTODIAN' });
    await settled();
    expect(document.querySelector('[data-refused-claim="VERIFIED"]')).not.toBeNull();
    expect(screen.getAllByTestId('refused-claim-note').length).toBeGreaterThan(0);
    expect(document.querySelector('[data-token="VERIFIED"]')).toBeNull();
  });
  it('historical TAR versions are preserved; the current version is INVALID and stays INVALID', async () => {
    renderAt('#/registry/REG-SYN-0004', { actor: 'ACT-CUSTODIAN' });
    await settled();
    const tv = screen.getByTestId('tar-versions');
    expect(attrs('[data-tar-version]', 'data-tar-version')).toEqual(['1', '2']);
    expect(tv.querySelector('[data-current="true"]')!.getAttribute('data-tar-version')).toBe('2');
    expect(tv.querySelector('[data-refused-claim="VERIFIED"]')).not.toBeNull();
    expect(screen.getByTestId('outcome-class').textContent).toMatch(/Conflicting effect/);
  });
  it('six distinct representations; external ones are not available rather than fabricated', async () => {
    renderAt('#/registry/REG-SYN-0002', { actor: 'ACT-CUSTODIAN' });
    await settled();
    expect(attrs('[data-representation]', 'data-representation')).toEqual(['ORIGINAL_BYTES', 'RFC8785_CANONICAL', 'REGISTRY_STORED_TEXT', 'MERKLE_ROOT', 'TRANSACTION_REF', 'CONTRACT_REF']);
    for (const k of ['REGISTRY_STORED_TEXT', 'TRANSACTION_REF', 'CONTRACT_REF']) expect(document.querySelector(`[data-representation="${k}"]`)!.getAttribute('data-present')).toBe('false');
  });
  it('an indeterminate commitment is never shown as verified', async () => {
    renderAt('#/registry/REG-SYN-0003', { actor: 'ACT-CUSTODIAN' });
    await settled();
    expect(document.body.textContent).toMatch(/Indeterminate/i);
    expect(document.querySelector('[data-token="VERIFIED"]')).toBeNull();
  });
  it('batch recomputation runs in the browser: the tamper canary mismatches', async () => {
    renderAt('#/registry/BAT-SYN-0003?view=batches', { actor: 'ACT-CUSTODIAN' });
    await settled();
    await waitFor(() => expect(screen.getByTestId('merkle-recompute').getAttribute('data-recompute')).toBe('MISMATCH'));
  });
  it('a matching batch verifies an inclusion proof; simulated metrics stay separate from (absent) actual ones', async () => {
    renderAt('#/registry/BAT-SYN-0001?view=batches', { actor: 'ACT-CUSTODIAN' });
    await settled();
    await waitFor(() => expect(screen.getByTestId('merkle-recompute').getAttribute('data-recompute')).toBe('MATCH'));
    await waitFor(() => expect(screen.getByTestId('inclusion-proof').getAttribute('data-valid')).toBe('true'));
    expect(screen.getByTestId('simulated-metrics').textContent).toMatch(/arbitrary/);
    expect(screen.getByTestId('actual-metrics').textContent).toMatch(/PD-08/);
    expect(screen.getByTestId('recomputed-root').textContent).toContain('bd6803850b092ca8b23bac4690c20fc8f455c86668f356a12e3dc95cff55a5b1');
  });
  it('a fixture ANCHORED batch is refused', async () => {
    renderAt('#/registry/BAT-SYN-0005?view=batches', { actor: 'ACT-CUSTODIAN' });
    await settled();
    expect(document.querySelector('[data-refused-claim="ANCHORED"]')).not.toBeNull();
  });
  it('checksum evidence keeps the observed discrepancy and does not equate stored text with RFC 8785', async () => {
    renderAt('#/registry?view=representations', { actor: 'ACT-AUDITOR' });
    await settled();
    const c = screen.getByTestId('checksum-evidence');
    expect(c.textContent).toMatch(/2\s*\/\s*17|2 of 17/);
    expect(c.textContent).toMatch(/not proof|does not show|does not establish/i);
  });
});

describe('A03 automated accessibility (axe-core in jsdom; contrast checked in browser tests)', () => {
  it.each([
    ['#/soc', 'ACT-ANALYST'],
    ['#/soc/ALR-SYN-7001', 'ACT-ANALYST'],
    ['#/threat-intelligence', 'ACT-CTI'],
    ['#/threat-intelligence/CTI-SYN-0101?v=2', 'ACT-CTI'],
    ['#/artificial-intelligence', 'ACT-ANALYST'],
    ['#/artificial-intelligence/JOB-SYN-NLP-0001', 'ACT-CTI'],
    ['#/artificial-intelligence/JOB-SYN-LLM-0003', 'ACT-INCIDENT'],
    ['#/registry', 'ACT-CUSTODIAN'],
    ['#/registry/REG-SYN-0004', 'ACT-CUSTODIAN'],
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
