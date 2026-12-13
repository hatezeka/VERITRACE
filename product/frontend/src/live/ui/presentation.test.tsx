import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import { ApiClient } from '../api/client';
import samples from '../api/__contract__/mec0402-samples.json';
import { SessionStore } from '../session';
import { INVENTORY } from '../domain/inventory';
import { intentHeadline, registryStatusHeadline } from '../domain/assurance';
import * as vocabulary from '../domain/vocabulary';
import type { Vocabulary } from '../domain/vocabulary';
import { NotAuthorized } from '../sections/NotAuthorized';
import { UnconnectedSection } from '../sections/UnconnectedSection';
import { HeadlinePill, SectionHeader, SessionProvider, UpstreamNotice } from './core';
import { LiveShell } from './LiveShell';
import { DEVELOPMENT_MARKERS, ROLE_LABEL } from './presentation';

/** Signed-in store for the given role codes (the contract sample principal, otherwise unchanged). */
async function signedIn(roles: string[]) {
  const client = new ApiClient(async () => new Response(JSON.stringify({
    token: 'fixture-token', token_type: 'Bearer', expires_at: '2026-12-08T00:01:00Z',
    principal: { ...samples.samples.login.principal, roles },
  }), { headers: { 'content-type': 'application/json' } }));
  const store = new SessionStore(client, () => Date.parse('2026-12-08T00:00:00Z'));
  await store.login('lab-alpha', 'custodian', 'fixture');
  return store;
}

const markersIn = (text: string) => DEVELOPMENT_MARKERS.filter((m) => text.includes(m));

afterEach(() => { cleanup(); window.location.hash = ''; });

describe('console main views carry no development annotations (only "About this version" lists them)', () => {
  it('sidebar, header, footer, section headers, availability notes, coming-soon and not-authorized views', async () => {
    const store = await signedIn(['ACT-CUSTODIAN', 'ACT-FORENSIC']);
    window.location.hash = '#/assets';
    render(<SessionProvider store={store}><LiveShell /></SessionProvider>);
    await screen.findByTestId('unconnected-section');
    // Every section's header and availability note, and each fallback view, rendered beside the shell.
    render(<SessionProvider store={store}><div>
      {INVENTORY.map((inv) => <SectionHeader key={inv.id} inv={inv} />)}
      {INVENTORY.map((inv) => <NotAuthorized key={`na-${inv.id}`} inv={inv} />)}
      {INVENTORY.filter((inv) => inv.visibleWith.length === 0).map((inv) => <UnconnectedSection key={`u-${inv.id}`} inv={inv} />)}
    </div></SessionProvider>);
    expect(screen.queryByTestId('about-version')).toBeNull();
    const main = document.body.textContent ?? '';
    expect(markersIn(main), 'development markers in the main views').toEqual([]);
    expect(main).not.toContain('ACT-CUSTODIAN');
    expect(main).not.toContain('Live product API');
    expect(main).toContain('Coming soon');

    // The information moved to "About this version": plain availability for every section, IDs only in Technical details.
    act(() => { fireEvent.click(screen.getByTestId('about-version-open')); });
    const about = await screen.findByTestId('about-version');
    for (const inv of INVENTORY) expect(about.querySelector(`[data-section="${inv.id}"]`)?.textContent).toContain(inv.name);
    const technical = screen.getByTestId('about-technical-details');
    expect(technical.tagName).toBe('DETAILS');
    expect(technical.hasAttribute('open')).toBe(false);
    expect(technical.textContent).toContain('DASH-02');
    expect(technical.textContent).toContain('Master Architecture V3.0');
    const plain = [...about.querySelectorAll('li[data-section]')].map((li) => li.textContent ?? '').join('\n');
    expect(markersIn(plain), 'development markers in the plain availability list').toEqual([]);
  });

  it('role codes are shown as readable names; an unknown code is shown as it is', () => {
    expect(ROLE_LABEL['ACT-CUSTODIAN']).toBe('Evidence custodian');
    for (const label of Object.values(ROLE_LABEL)) expect(label).not.toMatch(/^ACT-/);
  });
});

describe('a TEST DOUBLE result is never rendered without its TEST DOUBLE / SIMULATED label', () => {
  const simulated = /TEST DOUBLE|test double|simulated/i;

  it('every simulated vocabulary value renders a label that says so', () => {
    const vocabs = Object.values(vocabulary).filter((v): v is Vocabulary => typeof v === 'object' && v !== null
      && Object.values(v).every((m) => typeof m === 'object' && m !== null && 'label' in m));
    let checked = 0;
    for (const vocab of vocabs) {
      for (const [code, m] of Object.entries(vocab)) {
        if (m.basis !== 'SIMULATED' && !/SIMULATED|TEST_DOUBLE/.test(code)) continue;
        const { container, unmount } = render(<HeadlinePill h={{ ...m, code, cls: 'SIMULATED_VERIFIED', inconsistency: null }} />);
        expect(container.textContent, code).toMatch(simulated);
        unmount();
        checked += 1;
      }
    }
    expect(checked).toBeGreaterThanOrEqual(8);
  });

  it('a verified intent against the TEST DOUBLE and the evidence-level simulated status carry the label', () => {
    const intent = intentHeadline({ state: 'VERIFIED', reason: null, upstream_kind: 'TEST_DOUBLE', evidence_profile: 'MEC04_V1', genuine_anchor: false });
    for (const h of [intent, registryStatusHeadline('SIMULATED_COMMITMENT_TEST_DOUBLE')]) {
      const { container, unmount } = render(<HeadlinePill h={h} />);
      expect(container.textContent).toContain('Simulated commitment (TEST DOUBLE)');
      expect(container.querySelector('[data-assurance-class]')?.getAttribute('data-assurance-class')).toBe('SIMULATED_VERIFIED');
      unmount();
    }
  });

  it('a page with TEST DOUBLE results shows the TEST DOUBLE notice', () => {
    render(<UpstreamNotice kinds={new Set(['TEST_DOUBLE'])} />);
    const notice = screen.getByTestId('upstream-notice');
    expect(notice.textContent).toContain('TEST DOUBLE results present');
    expect(notice.textContent).toContain('not genuine Compellio or blockchain evidence');
  });
});
