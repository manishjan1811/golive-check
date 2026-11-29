// --browser: open the home page in real headless Chrome, sized like a phone.
import { findChrome, launch, inspectPage, browserSupported } from '../browser.js';
import { formatBytes, plural, sameSite, shortPath } from '../util.js';

export const group = { id: 'browser', name: 'Real browser (phone)' };

const TRACKER_COOKIE = /^(_ga|_ga_\w+|_gid|_gat\w*|_gcl_\w+|_fbp|_fbc|fr|_hj\w+|_clck|_clsk|_uetsid|_uetvid|_ttp|_tt_enable_cookie|li_sugr|bcookie|lidc|IDE|test_cookie|NID|_pin_unauth|_scid|hubspotutk|__hstc|__hssc|mp_\w+_mixpanel|ajs_anonymous_id|_ym_uid|_ym_d|YSC|VISITOR_INFO1_LIVE|VISITOR_PRIVACY_METADATA)$/;

/** Run Chrome once and share the result (the Accessibility group reads it too). */
export function runBrowser(ctx) {
  if (!ctx.browserPromise) ctx.browserPromise = doRun(ctx);
  return ctx.browserPromise;
}

async function doRun(ctx) {
  if (!browserSupported()) return { error: 'Browser mode needs Node.js 22 or newer (for its built-in WebSocket)' };
  const chrome = findChrome(ctx.opts.chrome);
  if (!chrome) return { error: 'No Chrome, Edge, Chromium or Brave was found. Install Chrome, or give its path with --chrome' };
  let b;
  try {
    b = await launch(chrome);
    const r = await inspectPage(b.cdp, ctx.page.url, { timeout: Math.min(ctx.opts.timeout * 1000 * 2, 40000) });
    return { ...r, chrome };
  } catch (e) {
    return { error: `Chrome could not test the page: ${e.message}` };
  } finally {
    await b?.close();
  }
}

const grade = (v, good, poor) => (v <= good ? 'good' : v <= poor ? 'needs work' : 'poor');

export async function run(ctx, add) {
  const r = await runBrowser(ctx);
  if (r.error) {
    add({ id: 'browser.skip', title: 'Real browser checks', status: 'skip', summary: r.error });
    return;
  }
  // Never report "passed" for a page Chrome could not open.
  const staticWordsCheck = ctx.doc.text ? ctx.doc.text.split(/\s+/).length : 0;
  if (r.navError || (r.inspect && r.inspect.words === 0 && staticWordsCheck > 30 && r.failed.some((f) => f.type === 'Document'))) {
    add({
      id: 'browser.skip',
      title: 'Real browser checks',
      status: 'skip',
      summary: `Chrome could not open the page (${r.navError || r.failed.find((f) => f.type === 'Document')?.reason}), so the browser checks were skipped`,
    });
    return;
  }
  const i = r.inspect || {};

  // 1. JavaScript errors
  const errors = [...new Set(r.errors.filter(Boolean))];
  add({
    id: 'browser.errors',
    title: 'No JavaScript errors',
    level: 'medium',
    status: errors.length ? 'fail' : 'pass',
    summary: errors.length ? `${plural(errors.length, 'error')} in the browser console while the page loads` : 'No errors in the browser console',
    evidence: errors.slice(0, 5),
    why: 'A script error can stop a menu, a form or the checkout from working, and visitors will not tell you.',
    fix: 'Open the page, press F12 → Console, and fix the errors from the top (the first one often causes the rest).',
  });

  // 2. Files that failed to load
  // favicon.ico has its own check under SEO, so it is not counted here.
  const broken = [...r.bad, ...r.failed.filter((f) => !/BLOCKED|blocked/i.test(f.reason || '') || /mixed/i.test(f.reason || ''))].filter((f) => !/\/favicon\.ico(\?|$)/i.test(f.url || ''));
  const important = broken.filter((f) => ['Script', 'Stylesheet', 'Document', 'Font'].includes(f.type));
  add({
    id: 'browser.resources',
    title: 'All files load',
    level: important.length ? 'medium' : 'low',
    status: broken.length ? 'fail' : 'pass',
    summary: broken.length ? `${plural(broken.length, 'file')} on the page failed to load` : `All ${plural(r.requests, 'request')} loaded`,
    evidence: broken.slice(0, 6).map((f) => `${f.status || f.reason}: ${f.type ? `${f.type.toLowerCase()} ` : ''}${f.url && sameSite(f.url, ctx.host) ? shortPath(f.url) : (f.url || '').slice(0, 80)}`),
    why: 'A missing script or style breaks part of the page. A missing image shows an empty box.',
    fix: 'Fix the file paths, or remove references to files that no longer exist.',
  });

  // 3. Core Web Vitals measured in the browser
  const v = i.vitals || {};
  const lcp = Math.round(v.lcp || i.timing?.fcp || 0);
  const cls = Math.round((v.cls || 0) * 1000) / 1000;
  const tbt = Math.round(v.tbt || 0);
  const grades = [grade(lcp, 2500, 4000), grade(cls, 0.1, 0.25), grade(tbt, 200, 600)];
  add({
    id: 'browser.vitals',
    title: 'Loading speed in a real browser',
    level: grades.includes('poor') ? 'medium' : 'low',
    status: grades.every((g) => g === 'good') ? 'pass' : 'fail',
    summary: `Largest Contentful Paint ${(lcp / 1000).toFixed(1)} s (${grades[0]}), layout shift ${cls} (${grades[1]}), blocking time ${tbt} ms (${grades[2]})`,
    evidence: [`Measured on this computer's connection with a phone-sized screen; a real mid-range phone on mobile data is usually slower. Use --psi for Google's numbers.`],
    why: 'These are Google\'s Core Web Vitals: how fast the main content shows, whether the page jumps around, and how long the page is too busy to respond.',
    fix: 'LCP: smaller hero image, preload it, faster server. Layout shift: set width/height on images and reserve space for ads and embeds. Blocking time: less JavaScript on load.',
  });

  // 4. Fits a phone screen
  const o = i.overflow || {};
  const sideways = o.width && o.width <= 500 && o.scrollWidth > o.width + 2;
  add({
    id: 'browser.mobile-layout',
    title: 'Fits a phone screen',
    level: 'medium',
    status: !o.width ? 'skip' : o.width > 500 ? 'skip' : sideways ? 'fail' : 'pass',
    summary: !o.width
      ? 'Could not measure the layout'
      : o.width > 500
        ? 'Skipped: the page has no mobile viewport tag (see "Mobile friendly")'
        : sideways
          ? `The page is ${o.scrollWidth}px wide on a ${o.width}px phone, so it scrolls sideways`
          : 'Nothing sticks out past the edge of a phone screen',
    evidence: (o.wide || []).map((d) => `Too wide: ${d}`),
    why: 'A page that scrolls sideways feels broken on a phone, and Google flags it in Search Console.',
    fix: 'Find the element that is too wide (often a table, an image or a fixed width in CSS) and use max-width: 100%.',
  });

  // 5. Page weight
  const heavy = r.bytes > 3_000_000 || r.requests > 120;
  add({
    id: 'browser.weight',
    title: 'Total page weight',
    level: 'low',
    status: heavy ? 'fail' : 'pass',
    summary: `${formatBytes(r.bytes)} downloaded in ${plural(r.requests, 'request')}${heavy ? ' (heavy for mobile data)' : ''}`,
    why: 'Every megabyte costs time and money on mobile data.',
    fix: 'Compress images, remove unused scripts and fonts, and lazy-load what is below the first screen.',
  });

  // 6. Tracking cookies before consent
  const trackers = r.cookies.filter((c) => TRACKER_COOKIE.test(c.name) || !sameSite(`https://${c.domain.replace(/^\./, '')}/`, ctx.host));
  add({
    id: 'browser.cookies',
    title: 'No tracking cookies before consent',
    level: 'medium',
    status: trackers.length ? 'fail' : 'pass',
    summary: trackers.length
      ? `${plural(trackers.length, 'tracking cookie')} ${trackers.length === 1 ? 'was' : 'were'} set before the visitor clicked anything`
      : r.cookies.length
        ? `${plural(r.cookies.length, 'cookie')} set on load, none of them tracking cookies`
        : 'No cookies are set on load',
    evidence: trackers.slice(0, 8).map((c) => `${c.name} (${c.domain})`),
    why: 'Under India\'s DPDP Act and the GDPR, tracking needs consent first. This is the proof regulators and privacy tools look for.',
    fix: 'Load analytics, pixels and video embeds only after the visitor accepts (a consent tool, or Google Consent Mode with "denied" by default).',
  });

  // 7. What the visitor really sees
  const staticWords = ctx.doc.text ? ctx.doc.text.split(/\s+/).length : 0;
  add({
    id: 'browser.rendered',
    title: 'Text after JavaScript runs',
    status: 'info',
    summary: `${plural(i.words || 0, 'word')} on screen after JavaScript runs (${plural(staticWords, 'word')} in the HTML)${staticWords < 30 && (i.words || 0) > 100 ? '. Search engines that do not run JavaScript see almost nothing' : ''}`,
  });

  ctx.screenshot = r.screenshot ? `data:image/jpeg;base64,${r.screenshot}` : null;
}
