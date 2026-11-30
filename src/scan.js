import { randomBytes } from 'node:crypto';
import { createClient, isTlsError } from './http.js';
import { parseHTML } from './html.js';
import { isLocalHost, WEIGHT, BUCKET, VERSION, plural } from './util.js';
import { detectPlatform, suggestCsp, formatHeaders, PLATFORMS } from './platform.js';
import { detectSite } from './detect.js';
import { headersGrade } from './grade.js';
import * as https from './checks/https.js';
import * as domain from './checks/domain.js';
import * as security from './checks/security.js';
import * as code from './checks/code.js';
import * as files from './checks/files.js';
import { isListing } from './checks/files.js';
import * as doors from './checks/doors.js';
import * as apis from './checks/apis.js';
import * as cms from './checks/cms.js';
import * as payments from './checks/payments.js';
import * as seo from './checks/seo.js';
import * as pages from './checks/pages.js';
import * as speed from './checks/speed.js';
import * as browser from './checks/browser.js';
import * as a11y from './checks/a11y.js';
import * as privacy from './checks/privacy.js';
import * as language from './checks/language.js';
import * as backend from './checks/backend.js';
import * as quality from './checks/quality.js';
import * as exposures from './checks/exposures.js';

const MODULES = [https, domain, security, code, files, doors, exposures, apis, cms, payments, seo, pages, speed, browser, a11y, privacy, language, backend, quality];
export const GROUPS = MODULES.map((m) => m.group);

export class ScanError extends Error {}

export function normalizeTarget(input) {
  let s = String(input || '').trim();
  if (!s) throw new ScanError('Please give a website address, for example: golive-check example.com');
  const explicit = /^https?:\/\//i.test(s);
  if (!explicit) {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) throw new ScanError('Only http:// and https:// addresses can be checked.');
    s = `https://${s}`;
  }
  let u;
  try {
    u = new URL(s);
  } catch {
    throw new ScanError(`"${input}" is not a valid website address.`);
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new ScanError('Only http:// and https:// addresses can be checked.');
  u.hash = '';
  return { url: u.href, explicit };
}

const NOTES = 'https://manishjan1811.github.io/vapt-notes/pages';
// "Learn more" for checks that don't name a vapt-notes page themselves (a check's own `learn` wins).
export const LEARN = [
  [/^security\.(hsts|csp|frames|nosniff|referrer|permissions)/, `${NOTES}/web/security-headers.html`],
  [/^(security|api)\.cors/, `${NOTES}/web/cors.html`],
  [/^files\.|^security\.(debug|versions|eol)/, `${NOTES}/web/information-disclosure.html`],
  [/^domain\.takeover|^pages\.takeover/, `${NOTES}/cloud/subdomain-takeover.html`],
];

function finalize(group, r) {
  return {
    id: r.id,
    group,
    title: r.title,
    status: r.status,
    level: r.level || 'info',
    summary: r.summary || '',
    evidence: r.evidence || [],
    why: r.why || '',
    fix: r.fix || '',
    learn: r.learn || (LEARN.find(([re]) => re.test(r.id || '')) || [])[1] || null,
  };
}

export function summarize(results) {
  let total = 0;
  let got = 0;
  const counts = { must: 0, should: 0, nice: 0, passed: 0, info: 0, skipped: 0 };
  let worst = null;
  for (const r of results) {
    if (r.status === 'pass') {
      counts.passed++;
      total += WEIGHT[r.level] || 0;
      got += WEIGHT[r.level] || 0;
    } else if (r.status === 'fail') {
      counts[BUCKET[r.level]]++;
      total += WEIGHT[r.level] || 0;
      if (r.level === 'critical') worst = 'critical';
      else if (r.level === 'high' && worst !== 'critical') worst = 'high';
    } else if (r.status === 'info') counts.info++;
    else counts.skipped++;
  }
  let score = total ? Math.round((100 * got) / total) : 100;
  // A good-looking number must not hide a blocking problem.
  if (worst === 'critical') score = Math.min(score, 49);
  else if (worst === 'high') score = Math.min(score, 69);
  let verdict;
  if (counts.must) {
    verdict = { key: 'not-ready', text: 'Not ready yet', detail: `Fix the ${plural(counts.must, 'must-fix item')} before launch` };
  } else if (counts.should) {
    verdict = { key: 'almost', text: 'Almost ready', detail: `Nothing blocks the launch, but ${plural(counts.should, 'item')} should be fixed soon` };
  } else {
    verdict = { key: 'ready', text: 'Ready to go live', detail: 'No blocking problems found' };
  }
  return { score, verdict, counts };
}

function buildHeaderFix(ctx) {
  if (!ctx.missingHeaders.length) return null;
  const csp = ctx.missingHeaders.some(([k]) => k.startsWith('Content-Security-Policy')) ? ctx.csp : null;
  const headers = ctx.missingHeaders.map(([k, v]) => [k, k.startsWith('Content-Security-Policy') ? ctx.csp.policy : v]);
  const out = formatHeaders(ctx.platform, headers, csp?.policy);
  return {
    platform: ctx.platform,
    platformName: PLATFORMS[ctx.platform],
    headers: headers.map(([k]) => k),
    ...out,
    cspNote:
      csp && ctx.platform === 'github-pages'
        ? `A CSP in a meta tag works at once (it cannot be "Report-Only"), so test every page after adding it.${csp.inlineScripts ? ` Your page has ${plural(csp.inlineScripts, 'inline script')}: add their hashes to script-src, or they will be blocked.` : ''}`
        : csp && csp.inlineScripts
        ? `Your page has ${plural(csp.inlineScripts, 'inline script')}. The policy above is "Report-Only", so nothing breaks: watch the browser console, add hashes or a nonce for those scripts, then rename the header to Content-Security-Policy.`
        : csp
          ? 'The policy above is "Report-Only", so nothing breaks. Watch the browser console for a few days, then rename the header to Content-Security-Policy.'
          : null,
  };
}

/**
 * Check one website. Returns a plain object: the results, the score and the verdict.
 * opts: { deep, only, maxJs, pages, psi, psiKey, timeout, maxRequests, onGroup }
 * For tests: { dns, rdapBase, wpApi, psiBase } replace the real DNS resolver and public APIs.
 */
export async function scan(input, opts = {}) {
  const o = { timeout: 15, maxRequests: 800, maxJs: 40, pages: 25, deep: false, psi: false, only: null, onGroup: null, ...opts };
  const startedAt = new Date();
  const client = createClient({ timeout: o.timeout * 1000, maxRequests: o.maxRequests });
  // Answers worth a second look after all checks ran: error pages, pages and JSON answers
  // (for debug details and server paths), folder listings met anywhere (crawled pages too),
  // and password prompts.
  const seen = { errors: [], pages: [], json: [], listings: [], auth: [] };
  const pageTexts = new Set(); // a catch-all site answers most probes with the same page
  client.watch((r, method) => {
    const auth = r.headers['www-authenticate'];
    if (auth && seen.auth.length < 50) seen.auth.push({ url: r.url, status: r.status, auth });
    if (method === 'HEAD' || !r.text || r.buf.subarray(0, 512).includes(0)) return;
    const type = r.headers['content-type'] || '';
    const text = r.text.slice(0, 20000);
    if (r.status >= 400) {
      if (seen.errors.length < 400) seen.errors.push({ url: r.url, status: r.status, type, text });
      return;
    }
    if (r.status !== 200) return;
    if (seen.listings.length < 50 && isListing(text, type)) seen.listings.push({ url: r.url, text });
    if (/json/i.test(type) && seen.json.length < 100) seen.json.push({ url: r.url, status: 200, type, text });
    else if (/html/i.test(type) && seen.pages.length < 60 && !pageTexts.has(text)) {
      pageTexts.add(text);
      seen.pages.push({ url: r.url, status: 200, type, text });
    }
  });
  const target = normalizeTarget(input);
  const pageOpts = { headers: { accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.8' }, maxBytes: 3_000_000 };

  let nav = await client.follow(target.url, pageOpts);
  let httpsError = null;
  if (nav.final.error && !target.explicit) {
    httpsError = nav.final.error;
    const alt = await client.follow(target.url.replace(/^https:/, 'http:'), pageOpts);
    if (!alt.final.error) nav = alt;
  }
  if (nav.final.error) {
    const hint = isTlsError(nav.final.error)
      ? ' Fix the certificate first, or run again with --insecure to check everything else.'
      : '';
    throw new ScanError(`Could not open ${target.url}: ${nav.final.error}.${hint}`);
  }
  if (nav.loop) throw new ScanError(`${target.url} redirects in a loop (or more than 10 times). Fix the redirects first.`);

  const page = nav.final;
  const url = new URL(page.url);
  const ctx = {
    opts: o,
    client,
    target,
    page,
    chain: nav.chain,
    httpsError,
    url,
    origin: url.origin,
    host: url.hostname,
    https: url.protocol === 'https:',
    local: isLocalHost(url.hostname),
    doc: parseHTML(page.text),
    platform: detectPlatform(page),
    dns: o.dns || null,
    found: {
      collected: null,
      js: [],
      jsBytes: 0,
      supabase: { urls: new Set(), keys: new Map(), tables: new Set(), buckets: new Set(), rpcs: new Set() },
      firebase: { used: false, dbs: new Set(), buckets: new Set() },
      dbUrls: new Map(),
    },
    missingHeaders: [],
    csp: null,
    results: [],
    seen,
  };
  ctx.notFound = await client.request(`${ctx.origin}/golive-check-missing-${randomBytes(4).toString('hex')}`, pageOpts);
  await code.collect(ctx);
  ctx.site = detectSite(ctx, ctx.found.js.map((f) => f.text));

  const groups = [];
  for (const mod of MODULES) {
    const g = mod.group;
    if (g.id === 'backend' && !o.deep) continue;
    if (g.id === 'browser' && !o.browser) continue;
    if (o.only && !o.only.includes(g.id)) continue;
    groups.push(g);
    o.onGroup?.(g);
    const add = (r) => ctx.results.push(finalize(g.id, r));
    try {
      await mod.run(ctx, add);
    } catch (e) {
      add({ id: `${g.id}.error`, title: `${g.name} checks`, status: 'skip', summary: `Could not finish: ${e.message}` });
    }
  }
  // Some checks look at every answer the other checks got, so they finish last.
  for (const mod of MODULES) {
    const g = mod.group;
    if (!mod.finish || !groups.includes(g)) continue;
    const add = (r) => ctx.results.push(finalize(g.id, r));
    try {
      await mod.finish(ctx, add);
    } catch (e) {
      add({ id: `${g.id}.finish-error`, title: `${g.name} checks`, status: 'skip', summary: `Could not finish: ${e.message}` });
    }
  }

  if (ctx.missingHeaders.some(([k]) => k.startsWith('Content-Security-Policy'))) ctx.csp = suggestCsp(ctx);

  return {
    tool: 'golive-check',
    version: VERSION,
    input: String(input),
    url: page.url,
    host: ctx.host,
    startedAt: startedAt.toISOString(),
    durationMs: Date.now() - startedAt.getTime(),
    requests: client.count,
    platform: { id: ctx.platform, name: PLATFORMS[ctx.platform] },
    site: ctx.site,
    screenshot: ctx.screenshot || null,
    pages: ctx.crawlPromise
      ? (await ctx.crawlPromise).pages.map((p) => ({ url: p.finalUrl || p.url, status: p.status || p.error, ms: p.ms, title: p.title || null, noindex: !!p.noindex, inSitemap: !!p.inSitemap }))
      : [],
    deep: o.deep,
    groups,
    results: ctx.results,
    headerFix: buildHeaderFix(ctx),
    headersGrade: headersGrade(ctx.results),
    ...summarize(ctx.results),
  };
}
