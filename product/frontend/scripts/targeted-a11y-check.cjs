/**
 * A01 publication: targeted keyboard, focus, zoom-reflow and text-spacing checks.
 * Supplementary scripted evidence only; it is not part of the Vitest or Playwright test inventory,
 * and it is not manual assistive-technology validation.
 * Usage (from prototypes/frontend, with `npm run preview` running): node scripts/targeted-a11y-check.cjs
 */
const { chromium } = require('playwright');
const BASE = process.env.A01_BASE_URL || 'http://127.0.0.1:4173/';
const SECTIONS = ['command', 'assets', 'organizations', 'users-and-roles'];
(async () => {
  const browser = await chromium.launch();
  const results = { keyboard: [], zoom: [], textSpacing: [], consoleErrors: [] };
  // Keyboard traversal per section at desktop
  for (const s of SECTIONS) {
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    await ctx.addInitScript((a) => sessionStorage.setItem('vt.actor', a), s === 'command' ? 'ACT-SOC-MANAGER' : 'ACT-ORG-ADMIN');
    const page = await ctx.newPage();
    page.on('console', m => { if (m.type() === 'error') results.consoleErrors.push(`${s}: ${m.text()}`); });
    await page.goto(BASE + '#/' + s);
    await page.waitForSelector('h1');
    await page.waitForTimeout(600);
    // Start sequential navigation from the document start, as after a fresh page load.
    await page.evaluate(() => { document.activeElement && document.activeElement.blur(); window.scrollTo(0, 0); });
    await page.goto(BASE + '#/' + s, { waitUntil: 'load' }); await page.reload(); await page.waitForSelector('h1'); await page.waitForTimeout(600);
    const seen = []; let noIndicator = []; let hiddenFocus = []; let firstStop = null;
    for (let i = 0; i < 120; i++) {
      await page.keyboard.press('Tab');
      const info = await page.evaluate(() => {
        const el = document.activeElement; if (!el || el === document.body) return null;
        const cs = getComputedStyle(el); const r = el.getBoundingClientRect();
        const ow = parseFloat(cs.outlineWidth) || 0;
        const indicator = (cs.outlineStyle !== 'none' && ow >= 2) || (cs.boxShadow && cs.boxShadow !== 'none');
        const label = (el.getAttribute('aria-label') || el.textContent || el.getAttribute('placeholder') || el.tagName).trim().slice(0, 40);
        const hidden = !!el.closest('[aria-hidden="true"],[inert]') || r.width === 0 || r.height === 0;
        return { tag: el.tagName, label, indicator, hidden, key: el.tagName + '|' + label + '|' + Math.round(r.x) + ',' + Math.round(r.y) };
      });
      if (!info) break;
      if (i === 0) firstStop = info.label;
      if (seen.includes(info.key)) break;
      seen.push(info.key);
      if (!info.indicator) noIndicator.push(info.label);
      if (info.hidden) hiddenFocus.push(info.label);
    }
    results.keyboard.push({ section: s, firstStop, stopsTraversed: seen.length, missingFocusIndicator: noIndicator, focusOnHiddenElement: hiddenFocus });
    await ctx.close();
  }
  // Zoom equivalents: 1280x720 at 200% => 640x360 CSS px, at 400% => 320x180 CSS px
  for (const [label, vp] of [['200% of 1280x720', { width: 640, height: 360 }], ['400% of 1280x720', { width: 320, height: 180 }]]) {
    for (const s of SECTIONS) {
      const ctx = await browser.newContext({ viewport: vp });
      await ctx.addInitScript((a) => sessionStorage.setItem('vt.actor', a), s === 'command' ? 'ACT-SOC-MANAGER' : 'ACT-ORG-ADMIN');
      const page = await ctx.newPage();
      await page.goto(BASE + '#/' + s); await page.waitForSelector('h1'); await page.waitForTimeout(600);
      const m = await page.evaluate(() => ({ overflowX: document.documentElement.scrollWidth - document.documentElement.clientWidth, h1: document.querySelector('h1').textContent.trim() }));
      // menu reachable by keyboard
      const menu = page.getByRole('button', { name: /navigation|menu/i }).first();
      let drawerOk = false;
      if (await menu.count()) { await menu.focus(); await page.keyboard.press('Enter'); await page.waitForTimeout(200);
        drawerOk = await page.getByRole('link', { name: /Users and Roles/ }).first().isVisible().catch(() => false);
        await page.keyboard.press('Escape'); }
      results.zoom.push({ zoom: label, viewport: `${vp.width}x${vp.height}`, section: s, h1: m.h1, pageOverflowXpx: m.overflowX, drawerNavigable: drawerOk });
      await ctx.close();
    }
  }
  // WCAG 1.4.12 text spacing
  for (const s of SECTIONS) {
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    await ctx.addInitScript((a) => sessionStorage.setItem('vt.actor', a), s === 'command' ? 'ACT-SOC-MANAGER' : 'ACT-ORG-ADMIN');
    const page = await ctx.newPage();
    await page.goto(BASE + '#/' + s); await page.waitForSelector('h1'); await page.waitForTimeout(600);
    await page.addStyleTag({ content: '*{line-height:1.5!important;letter-spacing:0.12em!important;word-spacing:0.16em!important}p{margin-bottom:2em!important}' });
    await page.waitForTimeout(150);
    const ov = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    results.textSpacing.push({ section: s, pageOverflowXpx: ov });
    await ctx.close();
  }
  await browser.close();
  console.log(JSON.stringify(results, null, 1));
})();
