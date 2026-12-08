import { useEffect, useState } from 'react';

/**
 * Minimal hash router (no dependency). Routes: #/<section-slug>[/<detail-id>][?query].
 * Hash routing keeps the prototype servable as static files without server rewrites.
 */
export interface Route {
  slug: string;
  detail: string | null;
  params: URLSearchParams;
}

const SAFE_SEGMENT = /^[A-Za-z0-9._-]{1,80}$/;

export function parseHash(hash: string): Route {
  const raw = hash.replace(/^#\/?/, '');
  const [path = '', query = ''] = raw.split('?');
  const parts = path.split('/').filter(Boolean).map((p) => {
    try {
      return decodeURIComponent(p);
    } catch {
      return '';
    }
  });
  const slug = parts[0] && SAFE_SEGMENT.test(parts[0]) ? parts[0] : 'command';
  const detail = parts[1] && SAFE_SEGMENT.test(parts[1]) ? parts[1] : null;
  return { slug, detail, params: new URLSearchParams(query) };
}

export function href(slug: string, detail?: string | null, params?: Record<string, string>): string {
  const q = params ? new URLSearchParams(Object.entries(params).filter(([, v]) => v !== '')).toString() : '';
  return `#/${slug}${detail ? `/${encodeURIComponent(detail)}` : ''}${q ? `?${q}` : ''}`;
}

export function navigate(to: string, opts: { replace?: boolean } = {}) {
  if (opts.replace) {
    history.replaceState(null, '', to);
    window.dispatchEvent(new HashChangeEvent('hashchange'));
  } else {
    window.location.hash = to.replace(/^#/, '');
  }
}

export function useRoute(): Route {
  const [route, setRoute] = useState(() => parseHash(window.location.hash));
  useEffect(() => {
    const on = () => setRoute(parseHash(window.location.hash));
    window.addEventListener('hashchange', on);
    return () => window.removeEventListener('hashchange', on);
  }, []);
  return route;
}
