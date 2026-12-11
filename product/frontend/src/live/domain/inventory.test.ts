import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { INVENTORY, integrationCounts } from './inventory';
import { ROUTES, ROUTE_SOURCES } from '../api/endpoints';
import { SECTIONS } from '../../app/sections';

describe('DASH inventory', () => {
  it('covers exactly the sixteen canonical sections with canonical names', () => {
    expect(INVENTORY.map((s) => s.id)).toEqual(SECTIONS.map((s) => s.id));
    for (const s of INVENTORY) {
      const def = SECTIONS.find((d) => d.id === s.id)!;
      expect(s.name).toBe(def.name);
      expect(s.slug).toBe(def.slug);
    }
    const c = integrationCounts();
    expect(Object.values(c).reduce((a, b) => a + b, 0)).toBe(16);
  });
  it('a LIVE section has every presented capability connected; any missing capability prevents LIVE', () => {
    for (const s of INVENTORY) {
      const allConnected = s.capabilities.every((c) => c.status === 'CONNECTED');
      if (s.integration === 'LIVE_LABORATORY' || s.integration === 'LIVE_GENUINE') expect(`${s.id}:${allConnected}`).toBe(`${s.id}:true`);
      if (!allConnected) expect(['LIVE_LABORATORY', 'LIVE_GENUINE']).not.toContain(s.integration);
    }
  });
  it('capabilities match the canonical section capability lists', () => {
    for (const s of INVENTORY) {
      const def = SECTIONS.find((d) => d.id === s.id)!;
      expect(s.capabilities.map((c) => c.id).sort()).toEqual([...def.capabilities].sort());
    }
  });
  it('unconnected sections call no route; connected ones only call declared routes', () => {
    const keys = new Set(ROUTES.map((r) => r.key));
    for (const s of INVENTORY) {
      if (s.integration === 'BACKEND_UNAVAILABLE') expect(s.routes.length + s.visibleWith.length).toBe(0);
      for (const r of s.routes) expect(keys.has(r)).toBe(true);
      for (const a of s.actions) expect(keys.has(a.route)).toBe(true);
    }
  });
  it('no section is labelled LIVE_GENUINE (no genuine upstream was qualified in F03)', () => {
    expect(integrationCounts().LIVE_GENUINE).toBe(0);
  });
});

describe('route table matches the core API and its custody-summary extension', () => {
  const here = (rel: string) => fileURLToPath(new URL(rel, import.meta.url));
  const api = fs.readFileSync(here('../../../../src/veritrace/api.py'), 'utf8');
  // The F03.01 branch keeps the MEC04.02 backend tree unchanged (no shared backend file is modified). MEC05 routes are
  // read from the integrated tree when present, otherwise from the pinned, digest-recorded snapshot of ce489385.
  const integrated = here('../../../../src/veritrace/api_forensics.py');
  const snapshot = here('../api/__contract__/mec05/api_forensics.py.txt');
  const hasIntegrated = fs.existsSync(integrated);
  const forensics = fs.readFileSync(hasIntegrated ? integrated : snapshot, 'utf8');
  const soc = fs.readFileSync(here('../../../../src/veritrace/api_soc.py'), 'utf8');
  const routes = hasIntegrated ? ROUTES : ROUTES.filter((route) => route.key !== 'custody.summary');
  const parse = (src: string) => {
    const out = new Set<string>();
    for (const m of src.matchAll(/Route\("(\/api\/v1[^"]+)",\s*\w+(?:,\s*methods=\["(\w+)"\])?\)/g)) out.add(`${m[2] ?? 'GET'} ${m[1]}`);
    return out;
  };
  const mec04 = parse(api);
  const mec05 = parse(forensics);
  const connectedSoc = [...parse(soc)].filter((route) => (route.includes('/incidents') && route !== 'POST /api/v1/incidents')
    || /\/soc\/(?:events|alerts)(?:$|\/)/.test(route));
  const cti = fs.readFileSync(here('../../../../src/veritrace/api_cti.py'), 'utf8');
  const connectedCti = [...parse(cti)].filter((route) => (route.includes('/cti/matches') || route.includes('/cti/objects/{key}')
    || route.includes('/audience-grants')) && !route.endsWith('/correlations'));
  const bcbcti = fs.readFileSync(here('../../../../src/veritrace/api_bcbcti.py'), 'utf8');
  const connectedBcbcti = parse(bcbcti);
  const backend = new Set([...mec04, ...mec05, ...connectedSoc, ...connectedCti, ...connectedBcbcti]);
  const fe = new Set(routes.map((r) => `${r.method} /api/v1${r.path}`));
  it('backend route counts match the selected backend source', () => {
    expect(mec04.size).toBe(ROUTE_SOURCES['api.py']);
    expect(mec05.size).toBe(hasIntegrated ? ROUTE_SOURCES['api_forensics.py'] : 30);
    expect(connectedSoc.length).toBe(ROUTE_SOURCES['api_soc.py']);
    expect(connectedCti.length).toBe(ROUTE_SOURCES['api_cti.py']);
    expect(connectedBcbcti.size).toBe(ROUTE_SOURCES['api_bcbcti.py']);
    expect(routes.length).toBe(mec04.size + mec05.size + connectedSoc.length + connectedCti.length + connectedBcbcti.size);
  });
  it('every frontend route exists in the backend with the same method', () => {
    for (const r of routes) expect(`${r.key}:${backend.has(`${r.method} /api/v1${r.path}`)}`).toBe(`${r.key}:true`);
  });
  it('every backend route (MEC04.02 and MEC05) is bound by the frontend; none silently ignored', () => {
    for (const b of backend) expect(`${b}:${fe.has(b)}`).toBe(`${b}:true`);
  });
  it('operations match the permission checks in the backend handlers', () => {
    const alertHandlers = fs.readFileSync(here('../../../../src/veritrace_soc/alerts.py'), 'utf8');
    const ctiPermissions = ['cti_access.py', 'cti_matching.py', 'bcbcti_observation.py', 'bcbcti_submission.py']
      .map((name) => fs.readFileSync(here(`../../../../src/veritrace/${name}`), 'utf8'));
    const sources = [api, forensics, soc, alertHandlers, cti, bcbcti, ...ctiPermissions];
    for (const r of routes.filter((x) => x.operation)) expect(`${r.key}:${sources.some((source) => source.includes(`"${r.operation}"`))}`).toBe(`${r.key}:true`);
  });
  it('the MEC05 snapshot is the pinned published file (digest recorded in MANIFEST.json)', async () => {
    const manifest = JSON.parse(fs.readFileSync(here('../api/__contract__/mec05/MANIFEST.json'), 'utf8')) as {
      files: Record<string, { sha256: string }>; integrated_api_forensics_sha256: string;
    };
    const { createHash } = await import('node:crypto');
    for (const [rel, f] of Object.entries(manifest.files)) {
      const digest = createHash('sha256').update(fs.readFileSync(here(`../api/__contract__/${rel}`))).digest('hex');
      expect(`${rel}:${digest}`).toBe(`${rel}:${f.sha256}`);
    }
    if (fs.existsSync(integrated)) {
      const live = createHash('sha256').update(fs.readFileSync(integrated)).digest('hex');
      expect(`api_forensics.py drift:${live}`).toBe(`api_forensics.py drift:${manifest.integrated_api_forensics_sha256}`);
    }
  });
  it('the incident API, projection and role grants match their pinned source digests', async () => {
    const manifest = JSON.parse(fs.readFileSync(here('../api/__contract__/incidents-manifest.json'), 'utf8')) as {
      files: Record<string, string>;
    };
    const { createHash } = await import('node:crypto');
    for (const [name, digest] of Object.entries(manifest.files)) {
      const live = createHash('sha256').update(fs.readFileSync(here(`../../../../src/${name}`))).digest('hex');
      expect(`${name}:${live}`).toBe(`${name}:${digest}`);
    }
  });
});

describe('MEC05 placement (AD-F03-01) and navigation operations (C5)', () => {
  const inv = (id: string) => INVENTORY.find((s) => s.id === id)!;
  it('Digital Forensics is a supporting capability of DASH-02, never an incident case (DASH-05)', () => {
    expect(inv('DASH-02').supporting?.map((c) => c.id)).toEqual(['CAP-09-01', 'CAP-09-02']);
    expect(inv('DASH-02').supporting?.every((c) => c.decision === 'AD-F03-01')).toBe(true);
    expect(inv('DASH-05').routes).toEqual(['incident.list', 'incident.detail', 'incident.action', 'incident.custody.propose']);
    for (const s of INVENTORY) if (s.id !== 'DASH-02') expect(s.routes.some((r) => r.startsWith('forensic.'))).toBe(false);
  });
  it('visibility operations follow the MEC05 grants', () => {
    expect(inv('DASH-02').visibleWith).toContain('forensic.read');
    expect(inv('DASH-03').visibleWith).toContain('provenance.read');
    expect(inv('DASH-04').visibleWith).toEqual(['custody.read']);
  });
  it('custody and provenance are not LIVE: unsigned records, blocked attestation, no projection continuation', () => {
    expect(inv('DASH-03').integration).toBe('PARTIALLY_INTEGRATED');
    expect(inv('DASH-04').integration).toBe('PARTIALLY_INTEGRATED');
    expect(inv('DASH-12').integration).toBe('PARTIALLY_INTEGRATED');
  });
  it('a MEC05 capability (CAP-09/10/11) has the same status in every section that presents it', () => {
    const seen = new Map<string, string>();
    for (const s of INVENTORY) for (const c of [...s.capabilities, ...(s.supporting ?? [])].filter((x) => /^CAP-(09|10|11)-/.test(x.id))) {
      const prev = seen.get(c.id);
      if (prev) expect(`${s.id}:${c.id}:${c.status}`).toBe(`${s.id}:${c.id}:${prev}`);
      else seen.set(c.id, c.status);
    }
  });
});
