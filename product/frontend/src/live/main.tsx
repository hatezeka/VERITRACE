/**
 * LIVE product console entry (F03). Product API only: this bundle imports no synthetic fixture module.
 * The A01–A04 controlled-fixture console is a separate entry (src/main.tsx → fixture.html).
 */
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import '../styles.css';
import { LiveApp } from './ui/LiveApp';

const el = document.getElementById('root');
if (!el) throw new Error('Root element missing');
createRoot(el).render(<StrictMode><LiveApp /></StrictMode>);
