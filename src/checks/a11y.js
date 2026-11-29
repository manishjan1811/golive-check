// Accessibility basics. Works on the HTML alone; with --browser it also checks
// what JavaScript adds, and text contrast.
import { meta, parseAttrs } from '../html.js';
import { plural } from '../util.js';
import { runBrowser } from './browser.js';

export const group = { id: 'a11y', name: 'Accessibility' };

const strip = (h) => h.replace(/<[^>]+>/g, ' ').replace(/&nbsp;|&#160;/g, ' ').replace(/\s+/g, ' ').trim();
const SKIP_TYPES = new Set(['hidden', 'submit', 'button', 'reset', 'image']);

/** Form fields, buttons and links without a name a screen reader can say. Works on raw HTML. */
export function staticA11y(html) {
  const labelFor = new Set([...html.matchAll(/<label\b([^>]*)>/gi)].map((m) => parseAttrs(m[1]).for).filter(Boolean));
  const wrapped = new Set();
  for (const m of html.matchAll(/<label\b[^>]*>([\s\S]*?)<\/label>/gi)) {
    for (const f of m[1].matchAll(/<(input|select|textarea)\b([^>]*)>/gi)) wrapped.add(f[0]);
  }
  const unlabeled = [];
  let fields = 0;
  for (const m of html.matchAll(/<(input|select|textarea)\b([^>]*)>/gi)) {
    const a = parseAttrs(m[2]);
    if (m[1].toLowerCase() === 'input' && SKIP_TYPES.has((a.type || 'text').toLowerCase())) continue;
    fields++;
    if (a['aria-label'] || a['aria-labelledby'] || a.title || (a.id && labelFor.has(a.id)) || wrapped.has(m[0])) continue;
    unlabeled.push(`${m[1].toLowerCase()}${a.name ? `[name=${a.name}]` : a.id ? `#${a.id}` : ''}${a.placeholder ? ` (placeholder only: "${a.placeholder.slice(0, 30)}")` : ''}`);
  }
  const named = (attrs, inner) => {
    const a = parseAttrs(attrs);
    if (a['aria-label'] || a['aria-labelledby'] || a.title) return true;
    if (strip(inner)) return true;
    if (/<img\b[^>]*\balt=["'][^"']+["']/i.test(inner)) return true;
    return /<title>[^<]+<\/title>|aria-label=["'][^"']+["']/i.test(inner);
  };
  const buttons = [...html.matchAll(/<button\b([^>]*)>([\s\S]*?)<\/button>/gi)];
  const anchors = [...html.matchAll(/<a\b([^>]*\bhref=[^>]*)>([\s\S]*?)<\/a>/gi)];
  const unnamedButtons = buttons.filter((m) => !named(m[1], m[2])).map((m) => `button${parseAttrs(m[1]).class ? `.${parseAttrs(m[1]).class.split(/\s+/)[0]}` : ''}`);
  const unnamedLinks = anchors.filter((m) => !named(m[1], m[2])).map((m) => `link → ${(parseAttrs(m[1]).href || '').slice(0, 50)}`);
  return { unlabeled, unnamedButtons, unnamedLinks, counts: { fields, buttons: buttons.length, links: anchors.length } };
}

export async function run(ctx, add) {
  const { doc } = ctx;
  const br = ctx.opts.browser ? await runBrowser(ctx) : null;
  const live = br && !br.error && !br.navError ? br.inspect?.a11y : null;
  const data = live || staticA11y(doc.html);
  const source = live ? 'after JavaScript runs' : 'in the HTML';

  // 1. Zoom
  const vp = meta(doc, 'viewport') || '';
  const max = parseFloat((vp.match(/maximum-scale\s*=\s*([\d.]+)/i) || [])[1] || '10');
  const noZoom = /user-scalable\s*=\s*(no|0)/i.test(vp) || max < 2;
  add({
    id: 'a11y.zoom',
    title: 'Visitors can zoom in',
    level: 'medium',
    status: noZoom ? 'fail' : 'pass',
    summary: noZoom ? `Zoom is blocked on phones (${vp})` : 'Pinch-to-zoom works',
    why: 'People with weaker eyesight zoom in to read. Blocking it makes the site hard or impossible for them to use.',
    fix: 'Remove user-scalable=no and maximum-scale from the viewport tag: width=device-width, initial-scale=1',
  });

  // Not applicable is not a pass: a page with no form, no buttons or no headings earns no points for them.
  const counts = data.counts || null;
  const noFields = counts ? counts.fields === 0 && !data.unlabeled.length : false;
  const noControls = counts ? counts.buttons + counts.links === 0 && !data.unnamedButtons.length && !data.unnamedLinks.length : false;

  // 2. Form labels
  add({
    id: 'a11y.labels',
    title: 'Form fields have labels',
    level: 'medium',
    status: noFields ? 'skip' : data.unlabeled.length ? 'fail' : 'pass',
    summary: noFields
      ? `No form fields to check (${source})`
      : data.unlabeled.length
        ? `${plural(data.unlabeled.length, 'form field')} without a label (${source})`
        : `Form fields have labels (${source})`,
    evidence: data.unlabeled.slice(0, 6),
    why: 'Screen readers read the label to tell blind visitors what to type. A placeholder disappears as soon as you type, so it is not enough.',
    fix: 'Add <label for="email">Email</label> for each field (or aria-label="Email" if there is no room for visible text).',
  });

  // 3. Buttons and links with names
  const unnamed = [...data.unnamedButtons, ...data.unnamedLinks];
  add({
    id: 'a11y.names',
    title: 'Buttons and links have names',
    level: 'medium',
    status: noControls ? 'skip' : unnamed.length ? 'fail' : 'pass',
    summary: noControls
      ? `No buttons or links to check (${source})`
      : unnamed.length
        ? `${plural(unnamed.length, 'button or link', 'buttons and links')} with no text a screen reader can say (${source})`
        : `Every button and link has a name (${source})`,
    evidence: unnamed.slice(0, 6),
    why: 'Icon-only buttons (menu, cart, social icons) are read out as just "button" or "link", so blind visitors cannot tell what they do.',
    fix: 'Add aria-label="Open menu" (or visible text) to icon buttons and links.',
  });

  // 4. Text contrast (browser only)
  if (live && !live.checkedText && !(live.lowContrast || []).length) {
    add({ id: 'a11y.contrast', title: 'Text is easy to read (contrast)', status: 'skip', summary: 'No text on screen to check' });
  } else if (live) {
    const low = live.lowContrast || [];
    add({
      id: 'a11y.contrast',
      title: 'Text is easy to read (contrast)',
      level: low.length > 5 ? 'medium' : 'low',
      status: low.length ? 'fail' : 'pass',
      summary: low.length ? `${plural(low.length, 'piece of text', 'pieces of text')} with too little contrast against the background` : `Checked ${plural(live.checkedText, 'piece of text', 'pieces of text')}: contrast is fine`,
      evidence: low.slice(0, 6).map((x) => `"${x.text}" ratio ${x.ratio}:1 (needs ${x.need}:1)`),
      why: 'Light grey text on white is hard to read in sunlight and for older visitors. WCAG asks for 4.5:1 (3:1 for large text).',
      fix: 'Darken the text colour (or lighten the background) until a contrast checker shows at least 4.5:1.',
    });
  } else {
    add({ id: 'a11y.contrast', title: 'Text is easy to read (contrast)', status: 'skip', summary: br?.error || 'Run with --browser to check text contrast' });
  }

  // 5. Heading order (with --browser, the headings on screen after JavaScript runs)
  const liveHeadings = Array.isArray(live?.headings) ? live.headings : null;
  const levels = liveHeadings || doc.tags.filter((t) => /^h[1-6]$/.test(t.name)).map((t) => Number(t.name[1]));
  const where = liveHeadings ? 'after JavaScript runs' : 'in the HTML';
  const jumps = [];
  for (let k = 1; k < levels.length; k++) if (levels[k] > levels[k - 1] + 1) jumps.push(`h${levels[k - 1]} → h${levels[k]}`);
  add({
    id: 'a11y.headings',
    title: 'Headings in order',
    level: 'low',
    status: !levels.length ? 'skip' : jumps.length ? 'fail' : 'pass',
    summary: !levels.length ? `No headings to check (${where})` : jumps.length ? `Heading levels are skipped: ${[...new Set(jumps)].slice(0, 3).join(', ')}` : 'Heading levels go in order',
    why: 'Screen-reader users jump between headings like a table of contents. Skipped levels make the page structure confusing.',
    fix: 'Use h2 for sections under the h1, h3 inside those, and so on. Change font size with CSS, not by picking a different heading.',
  });
}
