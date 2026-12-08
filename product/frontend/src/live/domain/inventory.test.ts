import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { INVENTORY, integrationCounts } from './inventory';
import { ROUTES } from '../api/endpoints';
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

describe('route table matches the MEC04.02 backend (product/src/veritrace/api.py)', () => {
  const api = fs.readFileSync(fileURLToPath(new URL('../../../../src/veritrace/api.py', import.meta.url)), 'utf8');
  const backend = new Set<string>();
  for (const m of api.matchAll(/Route\("(\/api\/v1[^"]+)",\s*\w+(?:,\s*methods=\["(\w+)"\])?\)/g)) backend.add(`${m[2] ?? 'GET'} ${m[1]}`);
  it('every frontend route exists in the backend with the same method', () => {
    expect(backend.size).toBe(22);
    for (const r of ROUTES) expect(backend.has(`${r.method} /api/v1${r.path}`)).toBe(true);
  });
  it('every backend product route is bound by the frontend', () => {
    const fe = new Set(ROUTES.map((r) => `${r.method} /api/v1${r.path}`));
    for (const b of backend) expect(fe.has(b)).toBe(true);
  });
  it('operations match the permission checks in the backend handlers', () => {
    for (const r of ROUTES.filter((x) => x.operation)) expect(api).toContain(`"${r.operation}"`);
  });
});
