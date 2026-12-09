import { useEffect, useMemo, useState } from 'react';
import { CornerDownLeft, Server } from 'lucide-react';
import { Dialog } from '../components/ui/Dialog';
import { SearchInput } from '../components/ui/Input';
import { SECTIONS, isDeveloped } from './sections';
import { href, navigate } from './router';
import { useApp } from './AppContext';
import type { AssetVM } from '../domain/viewModels';

interface Result {
  key: string;
  label: string;
  hint: string;
  to: string;
}

/**
 * Search foundation: sections plus scope-aware synthetic entities obtained through the adapter
 * (so out-of-scope records are never searchable). Listbox pattern with arrow-key selection.
 */
export function SearchPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  return open ? <SearchPaletteContent onClose={onClose} /> : null;
}

function SearchPaletteContent({ onClose }: { onClose: () => void }) {
  const { adapter, scope } = useApp();
  const [q, setQ] = useState('');
  const [matches, setMatches] = useState<{
    adapter: typeof adapter; scope: typeof scope; text: string; assets: AssetVM[]; records: Result[];
  } | null>(null);
  const [selection, setSelection] = useState(0);
  const text = q.trim();

  useEffect(() => {
    if (text.length < 2) return;
    let live = true;
    const t = window.setTimeout(() => {
      // A02 records, through the same scope-aware adapter (denied or hidden records never appear).
      void Promise.all([
        adapter.listAssets(scope, { text, assetClass: '', lifecycle: '', evidence: '', page: 1, pageSize: 6 }),
        adapter.listEvidence(scope, { text, evidenceType: '', kind: '', source: '', incident: '', classification: '', retention: '', integrity: '', version: 'latest', page: 1, pageSize: 4 }),
        adapter.listIncidents(scope, { text, state: '', severity: '', owner: '', rule: '', evidence: '', from: '', to: '' }),
        // A03: threat intelligence objects, scope-aware like the rest (hidden objects never appear).
        adapter.listCti(scope, { text, collection: '', type: '', state: '', quality: '', freshness: '', incident: '', sharing: '' }),
      ]).then(([ast, ev, inc, cti]) => {
        if (!live) return;
        const assets = ast.state === 'ready' || ast.state === 'partial' ? ast.data.items : [];
        const evs = ev.state === 'ready' || ev.state === 'partial' ? ev.data.items.map((e) => ({ key: `${e.id}@${e.version}`, label: e.title, hint: `${e.id} v${e.version} · synthetic evidence`, to: href('evidence-vault', e.id, { v: String(e.version) }) })) : [];
        const incs = inc.state === 'ready' || inc.state === 'partial' ? inc.data.slice(0, 4).map((i) => ({ key: i.id, label: i.title, hint: `${i.id} · synthetic incident`, to: href('incident-management', i.id) })) : [];
        const ctis = cti.state === 'ready' || cti.state === 'partial' ? cti.data.slice(0, 4).map((c) => ({ key: `${c.id}@${c.version}`, label: `${c.observableType} indicator (inert)`, hint: `${c.id} v${c.version} · synthetic CTI`, to: href('threat-intelligence', c.id, { v: String(c.version) }) })) : [];
        setMatches({ adapter, scope, text, assets, records: [...evs, ...incs, ...ctis] });
      }, () => {
        if (live) setMatches(null);
      });
    }, 150);
    return () => {
      live = false;
      window.clearTimeout(t);
    };
  }, [text, adapter, scope]);

  const results = useMemo<Result[]>(() => {
    const t = text.toLowerCase();
    const sec = SECTIONS.filter((s) => !t || s.name.toLowerCase().includes(t) || s.id.toLowerCase().includes(t)).map((s) => ({
      key: s.id,
      label: s.name,
      hint: `${s.id}${isDeveloped(s) ? '' : ' · planned'}`,
      to: href(s.slug),
    }));
    const current = matches?.scope === scope && matches.adapter === adapter && matches.text === text ? matches : null;
    const assets = current?.assets.map((a) => ({ key: a.id, label: a.name, hint: `${a.id} · synthetic asset`, to: href('assets', a.id) })) ?? [];
    return [...sec, ...assets, ...(current?.records ?? [])].slice(0, 18);
  }, [adapter, matches, scope, text]);
  const active = Math.min(selection, Math.max(0, results.length - 1));

  function go(r: Result | undefined) {
    if (!r) return;
    navigate(r.to);
    onClose();
  }

  return (
    <Dialog open onClose={onClose} initialFocusSelector="input[type=search]" title="Search" description="Sections and synthetic records in your simulated scope. Arrow keys to move, Enter to open.">
      <div
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown') {
            e.preventDefault();
            setSelection(Math.min(Math.max(0, results.length - 1), active + 1));
          } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            setSelection(Math.max(0, active - 1));
          } else if (e.key === 'Enter') {
            e.preventDefault();
            go(results[active]);
          }
        }}
      >
        <SearchInput
          label="Search sections and records"
          value={q}
          onChange={(value) => { setQ(value); setSelection(0); }}
          placeholder="e.g. Assets, DASH-14, AST-SYN-0012"
          role="combobox"
          aria-expanded={results.length > 0}
          aria-controls="search-results"
          aria-activedescendant={results[active] ? `sr-${results[active].key}` : undefined}
          autoComplete="off"
        />
        <ul id="search-results" role="listbox" aria-label="Search results" className="mt-3 flex max-h-80 flex-col gap-px overflow-y-auto">
          {results.length === 0 && <li className="px-2 py-3 text-xs text-ink-3">No matching sections or records in your scope.</li>}
          {results.map((r, i) => (
            <li
              key={r.key}
              id={`sr-${r.key}`}
              role="option"
              aria-selected={i === active}
              onMouseEnter={() => setSelection(i)}
              onClick={() => go(r)}
              className={`flex cursor-pointer items-center justify-between gap-2 rounded px-2 py-1.5 text-[13px] ${i === active ? 'bg-accent/15 text-ink-1' : 'text-ink-2'}`}
            >
              <span className="flex min-w-0 items-center gap-2">
                {r.key.startsWith('AST') && <Server aria-hidden="true" size={13} />}
                <span className="truncate">{r.label}</span>
              </span>
              <span className="flex items-center gap-1 text-xs text-ink-3">
                {r.hint}
                {i === active && <CornerDownLeft aria-hidden="true" size={12} />}
              </span>
            </li>
          ))}
        </ul>
      </div>
    </Dialog>
  );
}
