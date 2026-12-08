import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { CANONICAL_DASHBOARD_SECTIONS, CANONICAL_SOURCES } from './canonical.generated';
import { SECTIONS } from '../../app/sections';

const repo = resolve(__dirname, '../../../../..');

describe('canonical sources', () => {
  it.each(CANONICAL_SOURCES.map((s) => [s.path, s.sha256]))('%s is unchanged since generation', (path, sha) => {
    const actual = createHash('sha256').update(readFileSync(resolve(repo, path))).digest('hex');
    expect(actual).toBe(sha);
  });

  it('the app exposes exactly the sixteen canonical sections with canonical IDs, names and modules', () => {
    const arch = JSON.parse(readFileSync(resolve(repo, 'docs/architecture/MASTER_ARCHITECTURE_V3.0.json'), 'utf8')) as { dashboard: { id: string; name: string; modules: string[] }[] };
    expect(arch.dashboard).toHaveLength(16);
    expect(SECTIONS).toHaveLength(16);
    expect(SECTIONS.map((s) => [s.id, s.name, s.modules])).toEqual(arch.dashboard.map((d) => [d.id, d.name, d.modules]));
    expect(CANONICAL_DASHBOARD_SECTIONS.map((d) => d.id)).toEqual(SECTIONS.map((s) => s.id));
  });

  it('section capability lists match the frontend functional specification', () => {
    const spec = readFileSync(resolve(repo, 'docs/product/FRONTEND_FUNCTIONAL_SPECIFICATION.md'), 'utf8');
    for (const s of SECTIONS) {
      const block = spec.split(`## ${s.id} `)[1]!.split('\n## ')[0]!;
      const line = block.split('\n').find((l) => l.startsWith('| Supporting modules and capabilities'))!;
      const caps = line.match(/CAP-\d\d-\d\d/g);
      expect(caps, s.id).toEqual(s.capabilities);
    }
  });

  it('exactly four sections are A01 prototypes: DASH-01, 13, 14, 15', () => {
    expect(SECTIONS.filter((s) => s.a01).map((s) => s.id)).toEqual(['DASH-01', 'DASH-13', 'DASH-14', 'DASH-15']);
  });
});
