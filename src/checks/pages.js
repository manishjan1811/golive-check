// Checks across every page the crawler read, not just the home page.
import { crawl, claimableService, CLAIMABLE, PER_TEMPLATE } from '../crawl.js';
import { plural, pool, shortPath } from '../util.js';

export const group = { id: 'pages', name: 'All pages' };

const path = (u) => shortPath(u);
const isBroken = (l) => l.status === 404 || l.status === 410 || (l.internal && l.status >= 500) || (!!l.error && !/timed out|request limit/.test(l.error));
const unknown = (l) => l.status === undefined || l.status === 401 || l.status === 403 || l.status === 429 || l.status === 999 || /timed out|request limit/.test(l.error || '');

/** Titles or descriptions shared by different pages. The same address with other query values counts as one page. */
export function dupes(pages, key) {
  const m = new Map();
  for (const p of pages) {
    const v = (p[key] || '').trim().toLowerCase();
    if (!v) continue;
    if (!m.has(v)) m.set(v, []);
    const page = (x) => { try { return new URL(x.finalUrl).pathname.replace(/\/((index|default)\.\w+)?$/i, '/'); } catch { return x.finalUrl; } };
    if (!m.get(v).some((q) => page(q) === page(p))) m.get(v).push(p);
  }
  return [...m.entries()].filter(([, list]) => list.length > 1);
}

export async function run(ctx, add) {
  if ((ctx.opts.pages ?? 25) <= 0) {
    add({ id: 'pages.off', title: 'All pages', status: 'skip', summary: 'Skipped: only the home page was checked (--pages 0)' });
    return;
  }
  const c = await crawl(ctx);
  const html = c.pages.filter((p) => p.html);
  const sources = [];
  if (c.sitemapUrls.length) sources.push(`${plural(c.sitemapUrls.length, 'address', 'addresses')} in the sitemap`);
  const skipped = [];
  if (c.skipped.limit) skipped.push(`${c.skipped.limit} more not read (limit ${c.limit}: raise it with --pages)`);
  if (c.skipped.robots) skipped.push(`${c.skipped.robots} skipped because robots.txt blocks them`);
  if (c.skipped.unsafe) skipped.push(`${c.skipped.unsafe} skipped because they could change something (logout, delete, add to cart…)`);
  if (c.skipped.variants) skipped.push(`${c.skipped.variants} skipped because they are the same page with other query values`);
  if (c.fromBrowser) skipped.push(`${plural(c.fromBrowser, 'link')} found by the browser, because the HTML has almost none (single-page app)`);
  // Pages that share one template are sampled, not all read: say which ones and how many.
  const sampled = (c.groups || []).filter((g) => g.found > g.checked && g.found > PER_TEMPLATE).sort((a, b) => b.found - a.found);
  for (const g of sampled.slice(0, 5)) skipped.push(`${g.label} (${g.key}): ${g.checked} of ${g.found} checked`);
  if (sampled.length > 5) skipped.push(`…and ${plural(sampled.length - 5, 'more page type')} sampled the same way`);
  add({
    id: 'pages.crawled',
    title: 'Pages checked',
    status: 'info',
    summary: `Read ${plural(c.pages.length, 'page')} and checked ${plural(c.links.size, 'link')}${sources.length ? ` (${sources.join(', ')})` : ''}`,
    evidence: skipped,
  });

  // 1. Pages that fail to load
  const failing = c.pages.filter((p) => p.status >= 500 || p.error);
  add({
    id: 'pages.errors',
    title: 'Pages load without errors',
    level: 'high',
    status: failing.length ? 'fail' : 'pass',
    summary: failing.length
      ? `${plural(failing.length, 'page')} answered with a server error`
      : `${plural(c.pages.filter((p) => p.status === 200).length, 'page')} loaded without errors${c.pages.some((p) => p.status === 404 || p.status === 410) ? ' (missing pages are listed under broken links)' : ''}`,
    evidence: failing.slice(0, 8).map((p) => `${path(p.url)}: ${p.error || p.status}`),
    why: 'Visitors and Google see an error instead of the page.',
    fix: 'Open these pages yourself and check the server or hosting error log.',
  });

  // 2. Broken links on your own site
  const links = [...c.links.values()];
  const brokenIn = links.filter((l) => l.internal && l.status !== undefined && isBroken(l));
  add({
    id: 'pages.broken-links',
    title: 'Broken links on your site',
    level: 'medium',
    status: brokenIn.length ? 'fail' : 'pass',
    summary: brokenIn.length
      ? `${plural(brokenIn.length, 'link')} to your own pages ${brokenIn.length === 1 ? 'goes' : 'go'} nowhere (404)`
      : `${plural(links.filter((l) => l.internal && l.status !== undefined).length, 'link')} to your own pages work`,
    evidence: brokenIn.slice(0, 10).map((l) => `${path(l.url)} (${l.error || l.status}) linked from ${[...l.from].slice(0, 2).map(path).join(', ')}`),
    why: 'Broken links annoy visitors, waste Google\'s time on your site, and make a new site look unfinished.',
    fix: 'Fix the address in the link, or redirect the old address (301) to the right page.',
  });

  // 3. Broken links to other sites
  const ext = links.filter((l) => !l.internal && l.status !== undefined);
  const brokenOut = ext.filter((l) => isBroken(l) && !unknown(l));
  add({
    id: 'pages.external-links',
    title: 'Links to other sites',
    level: 'low',
    status: brokenOut.length ? 'fail' : 'pass',
    summary: brokenOut.length
      ? `${plural(brokenOut.length, 'link')} to other sites ${brokenOut.length === 1 ? 'is' : 'are'} broken`
      : ext.length
        ? `Checked ${plural(ext.length, 'link')} to other sites: none broken`
        : 'No links to other sites found',
    evidence: brokenOut.slice(0, 8).map((l) => `${l.url.slice(0, 80)} (${l.error || l.status}) on ${[...l.from].slice(0, 1).map(path).join('')}`),
    why: 'Links to pages that no longer exist look careless and send visitors to an error.',
    fix: 'Update or remove these links.',
  });

  // 3b. Links and files that point to deleted cloud storage or sites anyone can claim
  const claimLinks = links.filter((l) => l.claimable);
  const assetUrls = [
    ...ctx.doc.scripts.map((sc) => sc.attrs.src).filter(Boolean),
    ...ctx.doc.tags.filter((t) => t.name === 'link' && /stylesheet/i.test(t.attrs.rel || '') && t.attrs.href).map((t) => t.attrs.href),
  ]
    .map((u) => {
      try {
        return new URL(u, ctx.page.url).href;
      } catch {
        return null;
      }
    })
    .filter((u) => u && new URL(u).origin !== ctx.origin && CLAIMABLE.some((x) => x.host.test(new URL(u).hostname)))
    .slice(0, 10);
  const assetChecks = await pool(assetUrls, 4, async (u) => {
    const r = await ctx.client.request(u, { maxBytes: 4096, timeout: 8000 });
    return { url: u, service: r.status >= 400 ? claimableService(u, r.text, r) : null };
  });
  const claimAssets = assetChecks.filter((x) => x.service);
  add({
    id: 'pages.takeover-links',
    title: 'No links to deleted cloud storage',
    level: claimAssets.length ? 'critical' : 'high',
    status: claimLinks.length || claimAssets.length ? 'fail' : 'pass',
    summary: claimAssets.length
      ? `The page loads code from cloud storage that no longer exists. Anyone can create it and run their code on your site`
      : claimLinks.length
        ? `${plural(claimLinks.length, 'link')} ${claimLinks.length === 1 ? 'points' : 'point'} to cloud storage or a site that no longer exists, so anyone can claim it and put their own content there`
        : 'No links point to deleted cloud storage or deleted sites',
    evidence: [
      ...claimAssets.map((x) => `Script or style from a deleted ${x.service}: ${x.url}`),
      ...claimLinks.slice(0, 6).map((l) => `${l.url.slice(0, 90)} (${l.claimable}) linked from ${[...l.from].slice(0, 1).map(path).join('')}`),
    ],
    why: 'This is "broken link hijacking": an attacker creates a bucket or site with that exact name and your visitors land on their page (or run their script) through your own link.',
    fix: 'Remove or fix the link now. If it was yours, create the bucket or site again under your account so nobody else can take the name.',
  });

  // 4. Internal links that go through a redirect
  const redirected = links.filter((l) => l.internal && l.redirects > 0 && l.status === 200);
  add({
    id: 'pages.redirect-links',
    title: 'Links point to the final address',
    level: 'low',
    status: redirected.length > 2 ? 'fail' : 'pass',
    summary: redirected.length ? `${plural(redirected.length, 'link')} on your pages ${redirected.length === 1 ? 'goes' : 'go'} through a redirect first` : 'Links go straight to the final address',
    evidence: redirected.slice(0, 6).map((l) => `${path(l.url)} → ${path(l.finalUrl)}`),
    why: 'Each redirect adds a delay, and Google prefers links to the real address.',
    fix: 'Change the links to the final address (often a missing trailing slash, or http:// instead of https://).',
  });

  // 5. Titles and descriptions
  const noTitle = html.filter((p) => !p.title);
  const dupTitles = dupes(html, 'title');
  add({
    id: 'pages.titles',
    title: 'Every page has its own title',
    level: noTitle.length ? 'medium' : 'low',
    status: noTitle.length || dupTitles.length ? 'fail' : 'pass',
    summary: noTitle.length || dupTitles.length
      ? [noTitle.length ? `${plural(noTitle.length, 'page')} without a title` : '', dupTitles.length ? `${plural(dupTitles.length, 'title')} used on more than one page` : ''].filter(Boolean).join(', ')
      : `${plural(html.length, 'page')}, each with its own title`,
    evidence: [
      ...noTitle.slice(0, 4).map((p) => `No title: ${path(p.finalUrl)}`),
      ...dupTitles.slice(0, 4).map(([t, list]) => `"${list[0].title.slice(0, 50)}" on ${list.slice(0, 3).map((p) => path(p.finalUrl)).join(', ')}${list.length > 3 ? '…' : ''}`),
    ],
    why: 'Google shows the title as the link in search results. Same titles make pages compete with each other.',
    fix: 'Give every page a title that says what is on that page, plus your brand name.',
  });
  const noDesc = html.filter((p) => !p.description);
  const dupDesc = dupes(html, 'description');
  add({
    id: 'pages.descriptions',
    title: 'Every page has its own description',
    level: 'low',
    status: noDesc.length || dupDesc.length ? 'fail' : 'pass',
    summary: noDesc.length || dupDesc.length
      ? [noDesc.length ? `${plural(noDesc.length, 'page')} without a description` : '', dupDesc.length ? `${plural(dupDesc.length, 'description')} used on more than one page` : ''].filter(Boolean).join(', ')
      : 'Every page has its own description',
    evidence: [...noDesc.slice(0, 4).map((p) => `No description: ${path(p.finalUrl)}`), ...dupDesc.slice(0, 3).map(([, list]) => `Same description on ${list.slice(0, 3).map((p) => path(p.finalUrl)).join(', ')}`)],
    fix: 'Write one or two plain sentences for each page (your SEO plugin or framework has a field for it).',
  });

  // 6. Headings
  const badH1 = html.filter((p) => p.h1 !== 1 && p.words > 50);
  add({
    id: 'pages.h1',
    title: 'One main heading per page',
    level: 'low',
    status: badH1.length ? 'fail' : 'pass',
    summary: badH1.length ? `${plural(badH1.length, 'page')} with no h1 or more than one` : 'Each page has one h1',
    evidence: badH1.slice(0, 6).map((p) => `${path(p.finalUrl)}: ${p.h1} h1`),
    fix: 'Use one <h1> for the main title of each page.',
  });

  // 7. noindex
  const noindex = html.filter((p) => p.noindex);
  const conflict = noindex.filter((p) => p.inSitemap);
  add({
    id: 'pages.noindex',
    title: 'Hidden pages are not in the sitemap',
    level: 'medium',
    status: conflict.length ? 'fail' : 'pass',
    summary: conflict.length
      ? `${plural(conflict.length, 'page')} ${conflict.length === 1 ? 'is' : 'are'} in the sitemap but ${conflict.length === 1 ? 'tells' : 'tell'} Google not to show ${conflict.length === 1 ? 'it' : 'them'} (noindex)`
      : noindex.length
        ? `${plural(noindex.length, 'page')} with noindex (fine for cart, account or thank-you pages): ${noindex.slice(0, 4).map((p) => path(p.finalUrl)).join(', ')}`
        : 'No page uses noindex',
    evidence: conflict.slice(0, 6).map((p) => path(p.finalUrl)),
    why: 'The sitemap says "please show this page", the page says "do not show me". Google ignores one of them, and you do not choose which.',
    fix: 'Remove noindex from pages you want in Google, or remove the page from the sitemap.',
  });

  // 8. Canonical on other pages
  const badCanon = html.filter((p) => {
    if (!p.canonical) return false;
    try {
      const c2 = new URL(p.canonical);
      return c2.hostname !== ctx.host || (ctx.https && c2.protocol === 'http:');
    } catch {
      return true;
    }
  });
  add({
    id: 'pages.canonical',
    title: 'Canonical addresses on every page',
    level: 'medium',
    status: badCanon.length ? 'fail' : 'pass',
    summary: badCanon.length ? `${plural(badCanon.length, 'page')} point their canonical to another domain or to http://` : 'Canonical addresses stay on this domain',
    evidence: badCanon.slice(0, 6).map((p) => `${path(p.finalUrl)} → ${p.canonical}`),
    why: 'Google may show the other address (often the test site) instead of your page.',
    fix: 'Set the site address to your live https:// domain in your framework or SEO plugin.',
  });

  // 9. Mixed content anywhere
  const mixedPages = html.filter((p) => p.mixed?.length);
  const heavy = mixedPages.some((p) => p.mixed.some((m) => m.heavy));
  add({
    id: 'pages.mixed',
    title: 'No http:// files on any page',
    level: heavy ? 'high' : 'low',
    status: mixedPages.length ? 'fail' : 'pass',
    summary: mixedPages.length ? `${plural(mixedPages.length, 'page')} load files over plain http://` : ctx.https ? 'Every page loads its files over https://' : 'Not an https:// site',
    evidence: mixedPages.slice(0, 6).map((p) => `${path(p.finalUrl)}: ${p.mixed[0].src}`),
    why: 'Browsers block http:// scripts and styles on https:// pages, so parts of those pages break.',
    fix: 'Change those addresses to https:// (a search-and-replace plugin helps on WordPress).',
  });

  // 10. Images without alt text, on all pages
  const imgs = html.flatMap((p) => p.images.map((i) => ({ ...i, page: p.finalUrl })));
  const noAlt = imgs.filter((i) => !i.alt);
  add({
    id: 'pages.alt',
    title: 'Alt text on all pages',
    level: 'low',
    status: !imgs.length ? 'skip' : noAlt.length ? 'fail' : 'pass',
    summary: !imgs.length ? 'No images found' : noAlt.length ? `${noAlt.length} of ${plural(imgs.length, 'image')} ${noAlt.length === 1 ? 'has' : 'have'} no alt text` : imgs.length === 1 ? 'The image has alt text' : `All ${imgs.length} images have alt text`,
    evidence: [...new Set(noAlt.map((i) => path(i.page)))].slice(0, 5).map((p) => `Missing on ${p}`),
    fix: 'Add a short alt="…" to each image (alt="" for decoration only).',
  });

  // 11. Sitemap health
  const sm = [...(c.sitemapChecks || new Map()).entries()];
  const smBroken = sm.filter(([, s]) => s.status === 404 || s.status === 410 || s.status >= 500);
  const smRedirect = sm.filter(([, s]) => s.redirects > 0 && s.status === 200);
  if (sm.length) {
    add({
      id: 'pages.sitemap',
      title: 'Sitemap addresses work',
      level: smBroken.length ? 'medium' : 'low',
      status: smBroken.length || smRedirect.length ? 'fail' : 'pass',
      summary: smBroken.length || smRedirect.length
        ? [smBroken.length ? `${plural(smBroken.length, 'address', 'addresses')} in the sitemap ${smBroken.length === 1 ? 'is' : 'are'} broken` : '', smRedirect.length ? `${smRedirect.length} redirect` : ''].filter(Boolean).join(', ')
        : `Checked ${plural(sm.length, 'sitemap address', 'sitemap addresses')}: all work`,
      evidence: [...smBroken.slice(0, 5).map(([u, s]) => `${path(u)} (${s.status || s.error})`), ...smRedirect.slice(0, 3).map(([u, s]) => `${path(u)} → ${path(s.finalUrl || '')}`)],
      why: 'Google trusts a sitemap less when it lists missing or moved pages.',
      fix: 'Rebuild the sitemap from your live pages (your SEO plugin or framework does this), and list only final addresses.',
    });
  }
}
