import { describe, expect, it, beforeEach } from 'vitest';
import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { App } from '../App';
import type { FixtureScenario } from '../data/adapters/types';
import { SECTIONS, isDeveloped, sectionBySlug } from '../app/sections';
import { PlannedSection } from './PlannedSection';
import { reportQueryFromParams } from './ReportsSection';
import { auditQueryFromParams } from './AuditSection';
import { effectiveHealth } from '../domain/a04';
import { SERVICES, A04_NOW } from '../data/adapters/synthetic/a04Fixtures';
import verificationFixtures from '../data/adapters/synthetic/a04/verificationFixtures.json';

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
const attr = (sel: string, a: string) => document.querySelector(sel)?.getAttribute(a) ?? null;

const xss = () => (window as unknown as { __xss?: number }).__xss;
beforeEach(() => {
  sessionStorage.clear();
  document.documentElement.className = '';
  delete (window as unknown as { __xss?: number }).__xss;
});

describe('A04 canonical mapping and navigation', () => {
  it('DASH-10, 11, 12 and 16 are A04 sections with canonical names and capabilities; sixteen developed, zero planned', () => {
    expect(SECTIONS.filter((s) => s.stage === 'A04').map((s) => `${s.id} ${s.name}`)).toEqual(['DASH-10 Independent Verification', 'DASH-11 Reports', 'DASH-12 Audit', 'DASH-16 System Health']);
    expect(SECTIONS.every(isDeveloped)).toBe(true);
    expect(sectionBySlug('audit')!.name).toBe('Audit'); // canonical name, not "Audit Logs" (logged disagreement)
  });
  it('the footer reports sixteen prototyped and zero planned; the brand link stays distinct from Command', async () => {
    renderAt('#/system-health', { actor: 'ACT-PLATFORM' });
    await settled();
    expect(screen.getByRole('contentinfo')).toHaveTextContent('A01–A04 frontend prototype · 16 canonical sections (16 prototyped, 0 planned)');
    expect(screen.getByTestId('mock-banner')).toHaveTextContent(/MOCK MODE.*A04-FIX-v1/);
    expect(screen.getByRole('navigation', { name: 'Breadcrumb' })).toHaveTextContent('System Health');
  });
  it('PlannedSection is still a working component (no section uses it after A04)', () => {
    render(<PlannedSection section={sectionBySlug('reports')!} />);
    expect(screen.getByText('Planned section — not implemented in A01')).toBeInTheDocument();
    expect(document.querySelector('[data-section-status="PLANNED"]')).not.toBeNull();
  });
});

describe('URL query parsing is strict', () => {
  it('reports: unknown values are dropped, text is bounded, page is clamped', () => {
    const q = reportQueryFromParams(new URLSearchParams('q=' + 'x'.repeat(500) + '&category=BOGUS&state=RELEASED&from=2026-13-40&page=-3'));
    expect([q.text.length, q.category, q.state, q.from, q.page]).toEqual([200, '', 'RELEASED', '', 1]);
  });
  it('audit: segment, role and action family are allow-listed', () => {
    const q = auditQueryFromParams(new URLSearchParams('segment=AUD-SEG-ALPHA-02&actor=ACT-ROOT&action=custody&outcome=DENIED'));
    expect([q.segment, q.actor, q.action, q.outcome]).toEqual(['AUD-SEG-ALPHA-02', '', 'custody', 'DENIED']);
    expect(auditQueryFromParams(new URLSearchParams('segment=../x')).segment).toBe('');
  });
});

describe('DASH-10 Independent Verification', () => {
  it('verifies the valid package in this runtime and shows ten independent dimensions without a score', async () => {
    renderAt('#/independent-verification/PKG-SYN-0001', { actor: 'ACT-VERIFIER' });
    await settled();
    await waitFor(() => expect(attr('[data-testid="disposition"]', 'data-disposition')).toBe('VERIFIED_IN_DECLARED_SCOPE'), { timeout: 5000 });
    expect(document.querySelectorAll('[data-dimension]')).toHaveLength(10);
    expect(document.body.textContent).not.toMatch(/\bscore\b.*\d+\s*%/i);
    expect(screen.getByTestId('production-trust')).toHaveTextContent(/not configured/i);
  });
  it('modified evidence bytes fail the content dimension', async () => {
    renderAt('#/independent-verification/PKG-SYN-0002', { actor: 'ACT-VERIFIER' });
    await settled();
    await waitFor(() => expect(attr('[data-testid="disposition"]', 'data-disposition')).toBe('FAILED_INVALID'), { timeout: 5000 });
    expect(attr('[data-dimension="content"]', 'data-dimension-outcome')).toBe('INVALID');
  });
  it('a role without a verification grant is denied without revealing the package', async () => {
    renderAt('#/independent-verification/PKG-SYN-0001', { actor: 'ACT-ANALYST' });
    await settled();
    expect(document.querySelector('[data-state="denied"]')).not.toBeNull();
    expect(document.body.textContent).not.toContain('EV-SYN-000310');
  });
});

describe('DASH-11 Reports', () => {
  it('detail shows the disclaimer, claims with cross-links, limitations and version navigation', async () => {
    renderAt('#/reports/RPT-SYN-0001?v=2', { actor: 'ACT-SOC-MANAGER' });
    await settled();
    expect(screen.getByTestId('report-disclaimer')).toHaveTextContent(/Not signed, not certified, not court-admissible/);
    expect(document.querySelector('[data-claim-link="independent-verification/PKG-SYN-0001"]')).not.toBeNull();
    expect(screen.getByTestId('report-limitations').children.length).toBeGreaterThan(0);
    expect([...document.querySelectorAll('[data-version-link]')].map((a) => a.getAttribute('data-version-link'))).toEqual(['1', '2']);
    expect(screen.getByTestId('no-workflow')).toBeInTheDocument();
  });
  it('workflow buttons follow the canonical grants (auditor cannot approve; org admin can request a simulated approval)', async () => {
    const { unmount } = renderAt('#/reports/RPT-SYN-0005', { actor: 'ACT-AUDITOR' });
    await settled();
    expect(document.querySelector('[data-state="denied"]')).not.toBeNull(); // REVIEWED: participants only
    unmount();
    sessionStorage.clear();
    renderAt('#/reports/RPT-SYN-0005', { actor: 'ACT-ORG-ADMIN' });
    await settled();
    const approve = document.querySelector('[data-report-action="approve"]') as HTMLButtonElement;
    expect(approve.getAttribute('aria-disabled') === 'true' || approve.disabled).toBe(false);
  });
  it('list filters are written to the URL', async () => {
    const user = userEvent.setup();
    renderAt('#/reports', { actor: 'ACT-SOC-MANAGER' });
    await settled();
    await user.selectOptions(screen.getByTestId('report-state'), 'WITHDRAWN');
    await waitFor(() => expect(window.location.hash).toContain('state=WITHDRAWN'));
    await settled();
    expect([...document.querySelectorAll('[data-report-link]')].map((a) => a.getAttribute('data-report-link'))).toEqual(['RPT-SYN-0008']);
  });
});

describe('DASH-12 Audit', () => {
  it('segment recomputation classifies a gap and states its local scope', async () => {
    renderAt('#/audit/AUD-SEG-ALPHA-02', { actor: 'ACT-AUDITOR' });
    await settled();
    await waitFor(() => expect(attr('[data-testid="segment-integrity"]', 'data-integrity')).toBe('GAP'));
    expect(screen.getByTestId('segment-integrity')).toHaveTextContent(/Not a tamper-proof guarantee/);
  });
  it('entry detail recomputes its digest and offers no edit control', async () => {
    renderAt('#/audit/AUD-SYN-ALPHA01-001', { actor: 'ACT-AUDITOR' });
    await settled();
    await waitFor(() => expect(attr('[data-testid="entry-integrity"]', 'data-digest-match')).toBe('MATCH'));
    expect(screen.queryByRole('button', { name: /edit|delete|annotate/i })).toBeNull();
  });
});

describe('DASH-16 System Health', () => {
  it('missing, stale, malformed and unconfigured telemetry are never shown as healthy', () => {
    const states = Object.fromEntries(SERVICES.map((s) => [s.id, effectiveHealth(s, A04_NOW).state]));
    expect(states).toMatchObject({ 'SVC-SYN-DB': 'OK', 'SVC-SYN-COLLECTOR-01': 'STALE', 'SVC-SYN-ML': 'NO_TELEMETRY', 'SVC-SYN-TELEMETRY': 'UNKNOWN', 'SVC-SYN-REGISTRY': 'NOT_CONFIGURED', 'SVC-SYN-RECOVERY': 'UNKNOWN' });
    expect(effectiveHealth({ configuration: 'CONFIGURED_SYNTHETIC', lastObservedAt: '2027-01-01T00:00:00Z', reportedStatus: 'OK', staleAfterSeconds: 60 }, A04_NOW).state).toBe('UNKNOWN');
    expect(effectiveHealth({ configuration: 'CONFIGURED_SYNTHETIC', lastObservedAt: A04_NOW, reportedStatus: 'GREEN', staleAfterSeconds: 60 }, A04_NOW).state).toBe('UNKNOWN');
  });
  it('overview renders effective states; detail offers simulated requests only', async () => {
    renderAt('#/system-health/SVC-SYN-ML', { actor: 'ACT-PLATFORM' });
    await settled();
    expect(attr('[data-service="SVC-SYN-ML"]', 'data-service-state')).toBe('NO_TELEMETRY');
    expect(screen.getByText('Not shown as healthy')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /restart|stop|scale|rotate/i })).toBeNull();
  });
  it('a component outside the recovery-only projection is denied exactly like a missing one', async () => {
    const { container, unmount } = renderAt('#/system-health/SVC-SYN-DB', { actor: 'ACT-CUSTODIAN' });
    await settled();
    const hidden = container.querySelector('main')!.textContent;
    unmount();
    renderAt('#/system-health/SVC-SYN-NOPE', { actor: 'ACT-CUSTODIAN' });
    await settled();
    expect(document.querySelector('main')!.textContent!.replace('SVC-SYN-NOPE', '')).toBe(hidden!.replace('SVC-SYN-DB', ''));
  });
});

describe('A04 safe rendering of untrusted imported text', () => {
  it('an imported package carrying markup in its fields and file name renders as inert text and fails closed', async () => {
    const user = userEvent.setup();
    renderAt('#/independent-verification?view=import', { actor: 'ACT-VERIFIER' });
    await settled();
    const payload = '<img src=x onerror="window.__xss=1"><script>window.__xss=1</script>';
    const pkg = JSON.parse(verificationFixtures.packages[0]!.text) as { packageId: string; evidence: { ref: string } };
    pkg.packageId = payload;
    pkg.evidence.ref = payload;
    const file = new File([JSON.stringify(pkg)], `${payload}.json`, { type: 'application/json' });
    await user.upload(screen.getByTestId('import-file'), file);
    await waitFor(() => expect(attr('[data-testid="disposition"]', 'data-disposition')).toMatch(/^FAILED_|^UNRESOLVED$/), { timeout: 5000 });
    expect(xss()).toBeUndefined();
    expect(document.querySelector('main img, main script')).toBeNull();
    expect(screen.getByTestId('import-view').textContent).toContain('<img src=x onerror=');
  });
});

describe('A04 empty, partial, error and unavailable states', () => {
  it.each([
    ['#/reports', 'ACT-SOC-MANAGER'],
    ['#/audit', 'ACT-AUDITOR'],
    ['#/system-health', 'ACT-PLATFORM'],
    ['#/independent-verification', 'ACT-VERIFIER'],
  ])('%s renders every non-ready scenario without inventing data', async (hash, actor) => {
    for (const scenario of ['empty', 'error', 'unavailable', 'partial'] as const) {
      const { unmount } = renderAt(hash, { actor, scenario });
      await settled();
      const state = document.querySelector('[data-state], [data-state-root]');
      expect(state, `${hash} ${scenario}`).not.toBeNull();
      if (scenario === 'partial') expect(document.querySelector('[data-state-root="partial"]') ?? document.querySelector('[data-state="ready"]')).not.toBeNull();
      else expect(document.querySelector(`[data-state="${scenario}"]`), `${hash} ${scenario}`).not.toBeNull();
      unmount();
      sessionStorage.clear();
    }
  });
});

describe('A04 automated accessibility (axe-core in jsdom; contrast checked in browser tests)', () => {
  it.each([
    ['#/independent-verification', 'ACT-VERIFIER'],
    ['#/independent-verification?view=trust', 'ACT-VERIFIER'],
    ['#/independent-verification?view=import', 'ACT-VERIFIER'],
    ['#/independent-verification?view=tamper', 'ACT-VERIFIER'],
    ['#/audit/AUD-SYN-ALPHA01-001', 'ACT-AUDITOR'],
    ['#/reports', 'ACT-SOC-MANAGER'],
    ['#/reports/RPT-SYN-0001?v=2', 'ACT-SOC-MANAGER'],
    ['#/audit', 'ACT-AUDITOR'],
    ['#/audit/AUD-SEG-ALPHA-04', 'ACT-AUDITOR'],
    ['#/system-health', 'ACT-PLATFORM'],
    ['#/system-health/SVC-SYN-OUTBOX', 'ACT-PLATFORM'],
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
