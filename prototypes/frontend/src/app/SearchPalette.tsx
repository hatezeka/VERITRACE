import { useEffect, useMemo, useRef, useState } from 'react';
import { CornerDownLeft, Server } from 'lucide-react';
import { Dialog } from '../components/ui/Dialog';
import { SearchInput } from '../components/ui/Input';
import { SECTIONS } from './sections';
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
  const { adapter, scope } = useApp();
  const [q, setQ] = useState('');
  const [assets, setAssets] = useState<AssetVM[]>([]);
  const [active, setActive] = useState(0);
  const listRef = useRef<HTMLUListElement>(null);

  useEffect(() => {
    if (!open) {
      setQ('');
      setAssets([]);
      return;
    }
    const text = q.trim();
    if (text.length < 2) {
      setAssets([]);
      return;
    }
    let live = true;
    const t = window.setTimeout(() => {
      void adapter.listAssets(scope, { text, assetClass: '', lifecycle: '', evidence: '', page: 1, pageSize: 6 }).then((r) => {
        if (live) setAssets(r.state === 'ready' || r.state === 'partial' ? r.data.items : []);
      });
    }, 150);
    return () => {
      live = false;
      window.clearTimeout(t);
    };
  }, [q, open, adapter, scope]);

  const results = useMemo<Result[]>(() => {
    const t = q.trim().toLowerCase();
    const sec = SECTIONS.filter((s) => !t || s.name.toLowerCase().includes(t) || s.id.toLowerCase().includes(t)).map((s) => ({
      key: s.id,
      label: s.name,
      hint: `${s.id}${s.a01 ? '' : ' · planned'}`,
      to: href(s.slug),
    }));
    const ast = assets.map((a) => ({ key: a.id, label: a.name, hint: `${a.id} · synthetic asset`, to: href('assets', a.id) }));
    return [...sec, ...ast].slice(0, 14);
  }, [q, assets]);

  useEffect(() => setActive(0), [q]);

  function go(r: Result | undefined) {
    if (!r) return;
    navigate(r.to);
    onClose();
  }

  return (
    <Dialog open={open} onClose={onClose} initialFocusSelector="input[type=search]" title="Search" description="Sections and synthetic records in your simulated scope. Arrow keys to move, Enter to open.">
      <div
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown') {
            e.preventDefault();
            setActive((a) => Math.min(results.length - 1, a + 1));
          } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            setActive((a) => Math.max(0, a - 1));
          } else if (e.key === 'Enter') {
            e.preventDefault();
            go(results[active]);
          }
        }}
      >
        <SearchInput
          label="Search sections and records"
          value={q}
          onChange={setQ}
          placeholder="e.g. Assets, DASH-14, AST-SYN-0012"
          role="combobox"
          aria-expanded={results.length > 0}
          aria-controls="search-results"
          aria-activedescendant={results[active] ? `sr-${results[active].key}` : undefined}
          autoComplete="off"
        />
        <ul id="search-results" ref={listRef} role="listbox" aria-label="Search results" className="mt-3 flex max-h-80 flex-col gap-px overflow-y-auto">
          {results.length === 0 && <li className="px-2 py-3 text-xs text-ink-3">No matching sections or records in your scope.</li>}
          {results.map((r, i) => (
            <li
              key={r.key}
              id={`sr-${r.key}`}
              role="option"
              aria-selected={i === active}
              onMouseEnter={() => setActive(i)}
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
