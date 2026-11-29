// A small, polite crawler: reads up to --pages pages of the same site (from the
// sitemap and from links), then checks where every link goes.
// It only sends GET and HEAD requests, follows robots.txt, and never opens links
// that could change something (logout, delete, add-to-cart, unsubscribe…).
import { parseHTML, meta, links, tagsNamed, htmlTag } from './html.js';
import { pool, resolveUrl } from './util.js';
import { runBrowser } from './checks/browser.js';
import { TAKEOVER } from './checks/domain.js';

// Cloud storage and hosting that shows a "does not exist" page anyone could claim.
// Links are different from CNAMEs: bucket and site names on these services are first-come,
// so Google Cloud Storage stays here even though a GCS CNAME on your own domain is safe.
// { host, name, page({ status, headers, text, headerText }), skip }
const S3_REGIONAL = /^[a-z0-9][a-z0-9-]+-[0-9]{12}-[a-z0-9-]+-an\.s3\.[a-z0-9-]+\.amazonaws\.com$/;
export const CLAIMABLE = [
  {
    host: /(^|\.)s3[.-][\w.-]*amazonaws\.com$|^s3\.amazonaws\.com$/,
    name: 'Amazon S3 bucket',
    skip: S3_REGIONAL,
    page: (r) => /NoSuchBucket/.test(r.text) && !/x-guploader-uploadid|aliyunoss/.test(r.headerText),
  },
  { host: /(^|\.)storage\.googleapis\.com$/, name: 'Google Cloud Storage bucket', page: (r) => /NoSuchBucket|The specified bucket does not exist/.test(r.text) },
  { host: /\.blob\.core\.windows\.net$/, name: 'Azure storage account', page: (r) => /The specified (account|container) does not exist|ContainerNotFound/.test(r.text) },
  ...TAKEOVER.filter((t) => t.page && t.link !== false && t.service !== 'Amazon S3').map((t) => ({ host: t.cname, name: t.service, skip: t.skip, page: t.link || t.page })),
];

/**
 * The service name if this response says the bucket or site behind the address no longer exists.
 * `res` is the rest of the answer ({ status, headers }) when known.
 */
export function claimableService(url, body, res = {}) {
  let host;
  try {
    host = new URL(url).hostname;
  } catch {
    return null;
  }
  const headers = res.headers || {};
  const r = {
    status: res.status || 0,
    headers,
    text: body || '',
    headerText: Object.entries(headers).map(([k, v]) => `${k}: ${v}`).join('\n').toLowerCase(),
  };
  const hit = CLAIMABLE.find((c) => c.host.test(host) && !c.skip?.test(host) && c.page(r));
  return hit ? hit.name : null;
}

const ASSET = /\.(?:jpe?g|png|gif|webp|avif|svg|ico|bmp|pdf|zip|rar|7z|gz|tgz|tar|mp4|mp3|wav|webm|mov|avi|woff2?|ttf|eot|otf|css|js|mjs|map|json|xml|txt|csv|xlsx?|docx?|pptx?|exe|dmg|apk|ics)$/i;
// Links that could change something when opened. Words like "remove" or "cancel" only
// count as a whole path step (/remove, /cancel), so a page like /how-to-remove-stains is fine.
export const UNSAFE =
  /\b(?:logout|log-out|signout|sign-out|unsubscribe)\b|\/(?:delete|remove|destroy|cancel)(?:[/?#]|$)|[?&](?:remove_item|delete|add-to-cart|add_to_cart|empty-cart|action|token|_wpnonce)=|add-to-cart|\/wp-admin\/|\/wp-login|\/cart\/?\?|reset-password|\/checkout\/order-received/i;
const TRACKING = /^(utm_\w+|fbclid|gclid|msclkid|mc_cid|mc_eid|_ga)$/i;
const MAX_SITEMAP_URLS = 500;

export function normalize(u) {
  const x = new URL(u);
  x.hash = '';
  for (const k of [...x.searchParams.keys()]) if (TRACKING.test(k)) x.searchParams.delete(k);
  return x.href;
}

// ---------- robots.txt (RFC 9309) ----------
const BOT = 'golive-check';

/** True when the path matches a robots.txt pattern ("*" is any text). Linear-time, so a hostile file cannot hang us. */
function wildcard(pat, str) {
  let p = 0;
  let s = 0;
  let star = -1;
  let mark = 0;
  while (s < str.length) {
    if (p < pat.length && pat[p] !== '*' && pat[p] === str[s]) {
      p++;
      s++;
    } else if (p < pat.length && pat[p] === '*') {
      star = p++;
      mark = s;
    } else if (star !== -1) {
      p = star + 1;
      s = ++mark;
    } else return false;
  }
  while (p < pat.length && pat[p] === '*') p++;
  return p === pat.length;
}

// Compare paths the same way on both sides: non-ASCII and spaces percent-encoded, %xx in capitals.
const encodePath = (v) => {
  let out = '';
  for (const ch of v) {
    if (/[\x21-\x7e]/.test(ch)) out += ch;
    else {
      try {
        out += encodeURIComponent(ch);
      } catch {
        out += ch;
      }
    }
  }
  return out.replace(/%[0-9a-f]{2}/gi, (m) => m.toUpperCase());
};

/**
 * Allow and Disallow rules that apply to us, as [{ allow, pattern, length }]: the groups for
 * "golive-check" when the file has any, otherwise the "User-agent: *" groups (RFC 9309).
 */
export function robotsRules(text, agent = BOT) {
  const groups = [];
  let cur = null;
  for (const raw of String(text).replace(/^\uFEFF/, '').split(/\r\n|\r|\n/)) {
    const line = raw.replace(/#.*$/, '').trim();
    const i = line.indexOf(':');
    if (i < 0) continue;
    const key = line.slice(0, i).trim().toLowerCase();
    const value = line.slice(i + 1).trim();
    if (key === 'user-agent') {
      if (!cur || cur.closed) {
        cur = { agents: [], rules: [], closed: false };
        groups.push(cur);
      }
      cur.agents.push(value.split(/[/\s]/)[0].toLowerCase());
    } else if ((key === 'allow' || key === 'disallow') && cur) {
      cur.closed = true;
      if (!value) continue; // "Disallow:" with nothing after it blocks nothing
      let pattern = encodePath(value.startsWith('/') || value.startsWith('*') ? value : `/${value}`).replace(/\*+/g, '*');
      const length = pattern.length;
      const end = pattern.endsWith('$');
      if (end) pattern = pattern.slice(0, -1);
      cur.rules.push({ allow: key === 'allow', pattern, end, length });
    }
  }
  const mine = groups.filter((g) => g.agents.includes(agent.toLowerCase()));
  return (mine.length ? mine : groups.filter((g) => g.agents.includes('*'))).flatMap((g) => g.rules);
}

/** May we open this path (with its ?query)? The longest matching rule wins; Allow wins a tie. */
export function robotsAllowed(rules, path) {
  const p = encodePath(path);
  if (p === '/robots.txt') return true;
  let best = null;
  for (const r of rules) {
    if (!wildcard(r.end ? r.pattern : `${r.pattern}*`, p)) continue;
    if (!best || r.length > best.length || (r.length === best.length && r.allow && !best.allow)) best = r;
  }
  return !best || best.allow;
}

// ---------- page templates ----------
// A language prefix: an ISO 639-1 code, maybe with a region (/en/, /pt-br/, /zh-hant/, /es-419/).
const LANGS = 'aa ab af ak am an ar as av ay az ba be bg bi bm bn bo br bs ca ce ch co cr cs cu cv cy da de dv dz ee el en eo es et eu fa ff fi fj fo fr fy ga gd gl gn gu gv ha he hi ho hr ht hu hy hz ia id ie ig ii ik io is it iu ja jv ka kg ki kj kk kl km kn ko kr ks ku kv kw ky la lb lg li ln lo lt lu lv mg mh mi mk ml mn mr ms mt my na nb nd ne ng nl nn no nr nv ny oc oj om or os pa pi pl ps pt qu rm rn ro ru rw sa sc sd se sg si sk sl sm sn so sq sr ss st su sv sw ta te tg th ti tk tl tn to tr ts tt tw ty ug uk ur uz ve vi vo wa wo xh yi yo za zh zu';
const LOCALE = new RegExp(`^(?:${LANGS.split(' ').join('|')})(?:[-_](?:[a-z]{2}|\\d{3}|hans|hant))?$`, 'i');
const ID = /^\d+$|^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$|^(?=.*\d)[0-9a-f]{8,}$/i;
const INDEX = /^(index|default)\.\w+$/i;
export const PER_TEMPLATE = 3;

/**
 * Pages that most likely share one template get the same key: the last part of the address,
 * number ids and hex ids become ":slug" (/blog/my-post → /blog/:slug, /en/shop/42/red → /en/shop/:slug/:slug).
 * Top-level pages keep their own name (/about, /contact), and a language prefix (/en/) is kept.
 */
export function templateGroup(u) {
  let parts;
  try {
    parts = new URL(u).pathname.split('/').filter(Boolean);
  } catch {
    return '/';
  }
  // /blog/index.html is the /blog page; a front controller at the top (/index.php?route=…) keeps its name.
  if (parts.length > 1 && INDEX.test(parts[parts.length - 1])) parts.pop();
  const locale = parts.length > 1 && LOCALE.test(parts[0]) ? parts.shift() : null;
  const rest = parts.map((seg, i) => (ID.test(seg) || (i === parts.length - 1 && parts.length > 1) ? ':slug' : seg));
  return `/${[locale, ...rest].filter(Boolean).join('/')}`;
}

/** Order addresses so templates take turns: a1 b1 c1 a2 b2 a3… (stable, never random). */
export function interleaveByGroup(urls) {
  const byGroup = new Map();
  for (const u of urls) {
    const k = templateGroup(u);
    if (!byGroup.has(k)) byGroup.set(k, []);
    byGroup.get(k).push(u);
  }
  const lists = [...byGroup.values()];
  const out = [];
  for (let i = 0; out.length < urls.length; i++) for (const l of lists) if (i < l.length) out.push(l[i]);
  return out;
}

/** "Blog posts", "Product pages", "ReadNews pages": a plain name for a template group. */
export function templateLabel(key) {
  // The folder nearest the page names it best: /shop/products/:slug → "Product pages", and a
  // GitHub project site's /repo-name/ prefix doesn't take over every label.
  const word = key.split('/').filter((x) => x && x !== ':slug' && !LOCALE.test(x)).at(-1);
  if (!word) return 'Pages';
  let raw;
  try {
    raw = decodeURIComponent(word);
  } catch {
    raw = word;
  }
  const file = /\.\w+$/.test(raw); // a script name like ReadNews.aspx is not a plural
  let w = raw.replace(/\.\w+$/, '').replace(/[-_+]+/g, ' ').trim();
  const lower = w.toLowerCase();
  if (/^(blog|blogs|posts?|articles?|stories|story)$/.test(lower)) return 'Blog posts';
  if (lower === 'news') return 'News posts';
  if (/^(api|faq|faqs|cms|rss|pdf|sdk)$/.test(lower)) return `${lower.replace(/s$/, '').toUpperCase()} pages`;
  if (!file && w === lower) w = w.replace(/ies$/, 'y').replace(/(ch|sh|x)es$/, '$1').replace(/([^s])s$/, (m, c) => (/(us|is|ws)$/.test(w) ? m : c));
  return `${w.charAt(0).toUpperCase()}${w.slice(1)} pages`;
}

/** True when the image's box is fixed by attributes or CSS, so it cannot shift the page. */
export function sizedImage(a) {
  if ('width' in a && 'height' in a) return true;
  if ('data-nimg' in a) return true; // Next.js <Image>
  const style = (a.style || '').toLowerCase();
  if (/position\s*:\s*(absolute|fixed)/.test(style) || /aspect-ratio/.test(style) || (/(^|;)\s*width\s*:/.test(style) && /(^|;)\s*height\s*:/.test(style))) return true;
  const cls = ` ${(a.class || '').toLowerCase()} `;
  if (/\s(absolute|fixed|inset-0)\s|\saspect-|\ssize-/.test(cls)) return true;
  return /\sh-\S+/.test(cls) && /\sw-\S+/.test(cls);
}

function readPage(url, nav, sitemapSet) {
  const r = nav.final;
  const page = {
    url,
    finalUrl: r.url,
    status: r.status,
    error: r.error || null,
    ms: r.ms,
    ttfb: r.ttfb,
    size: r.size || r.buf?.length || 0,
    redirects: nav.chain.length - 1,
    inSitemap: sitemapSet.has(url) || sitemapSet.has(r.url),
    group: templateGroup(url),
    html: false,
  };
  if (r.status !== 200 || !/html/i.test(r.headers['content-type'] || '')) return { page, doc: null };
  const doc = parseHTML(r.text);
  const robots = [meta(doc, 'robots'), meta(doc, 'googlebot'), r.headers['x-robots-tag']].filter(Boolean).join(', ');
  Object.assign(page, {
    html: true,
    title: doc.title,
    description: meta(doc, 'description'),
    noindex: /noindex|\bnone\b/i.test(robots),
    canonical: links(doc, 'canonical')[0]?.attrs.href ? resolveUrl(links(doc, 'canonical')[0].attrs.href, r.url) : null,
    h1: tagsNamed(doc, 'h1').length,
    lang: htmlTag(doc).attrs.lang || null,
    words: doc.text ? doc.text.split(/\s+/).length : 0,
    images: tagsNamed(doc, 'img').map((t) => ({
      src: resolveUrl(t.attrs.src || '', r.url),
      alt: 'alt' in t.attrs,
      sized: sizedImage(t.attrs),
      lazy: (t.attrs.loading || '').toLowerCase() === 'lazy',
    })),
    mixed: [],
  });
  if (r.url.startsWith('https:')) {
    for (const s of doc.scripts) if (/^http:\/\//i.test(s.attrs.src || '')) page.mixed.push({ heavy: true, src: s.attrs.src });
    for (const t of doc.tags) {
      const a = t.attrs;
      if (t.name === 'link' && /stylesheet/i.test(a.rel || '') && /^http:\/\//i.test(a.href || '')) page.mixed.push({ heavy: true, src: a.href });
      if ((t.name === 'iframe' && /^http:\/\//i.test(a.src || '')) || (t.name === 'form' && /^http:\/\//i.test(a.action || ''))) page.mixed.push({ heavy: true, src: a.src || a.action });
      if (['img', 'audio', 'video', 'source'].includes(t.name) && /^http:\/\//i.test(a.src || '')) page.mixed.push({ heavy: false, src: a.src });
    }
  }
  return { page, doc };
}

/** Crawl the site once and remember the result on ctx. */
export function crawl(ctx) {
  if (!ctx.crawlPromise) ctx.crawlPromise = doCrawl(ctx);
  return ctx.crawlPromise;
}

async function doCrawl(ctx) {
  const { client, origin } = ctx;
  const limit = Math.max(1, ctx.opts.pages ?? 25);
  const out = { pages: [], links: new Map(), sitemapUrls: [], skipped: { robots: 0, unsafe: 0, limit: 0, variants: 0, template: 0 }, limit, fromBrowser: 0, groups: [] };

  // robots.txt rules and sitemap addresses
  const rb = await client.request(`${origin}/robots.txt`, { maxBytes: 100000 });
  const robotsOk = rb.status === 200 && !/^\s*</.test(rb.text);
  const rules = robotsOk ? robotsRules(rb.text) : [];
  const allowed = (u) => {
    const x = new URL(u);
    return robotsAllowed(rules, x.pathname + x.search);
  };
  const smStarts = robotsOk ? [...rb.text.matchAll(/^\s*sitemap\s*:\s*(\S+)/gim)].map((m) => m[1]) : [];
  if (!smStarts.length) {
    smStarts.push(`${origin}/sitemap.xml`);
    if (ctx.url.pathname.replace(/[^/]*$/, '') !== '/') smStarts.push(new URL('sitemap.xml', ctx.url).href);
  }
  const smQueue = [...smStarts];
  const seenSm = new Set();
  while (smQueue.length && seenSm.size < 6 && out.sitemapUrls.length < MAX_SITEMAP_URLS) {
    const u = smQueue.shift();
    if (seenSm.has(u)) continue;
    seenSm.add(u);
    const r = await client.request(u, { maxBytes: 5_000_000 });
    if (r.status !== 200) continue;
    const locs = [...r.text.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)].map((m) => m[1].replace(/&amp;/g, '&'));
    if (/<sitemapindex\b/i.test(r.text)) smQueue.push(...locs.slice(0, 5));
    else out.sitemapUrls.push(...locs.slice(0, MAX_SITEMAP_URLS - out.sitemapUrls.length));
  }
  const sitemapSet = new Set(out.sitemapUrls.map((u) => {
    try {
      return normalize(u);
    } catch {
      return u;
    }
  }));

  // Which links to follow
  const seen = new Set();
  const queue = [];
  // The same page with different query values (?RetURL=…, ?sort=…) is read at most twice.
  const variants = new Map();
  // Pages built from one template (/blog/:slug) are read PER_TEMPLATE at a time, in the order they
  // were found (links on the home page first, then the sitemap). The rest wait in `overflow` and are
  // read only when every template has had its turn and the page limit still has room.
  const groups = new Map();
  const overflow = [];
  const consider = (u) => {
    let n;
    try {
      n = normalize(u);
    } catch {
      return;
    }
    if (seen.has(n)) return;
    seen.add(n);
    const x = new URL(n);
    if (x.origin !== origin || ASSET.test(x.pathname)) return;
    if (x.search) {
      const key = `${x.pathname}?${[...x.searchParams.keys()].sort().join('&')}`;
      const count = variants.get(key) || 0;
      if (count >= 2) {
        out.skipped.variants++;
        return;
      }
      variants.set(key, count + 1);
    }
    if (UNSAFE.test(n)) {
      out.skipped.unsafe++;
      return;
    }
    if (!allowed(n)) {
      out.skipped.robots++;
      return;
    }
    const key = templateGroup(n);
    if (!groups.has(key)) groups.set(key, { key, found: 0, queued: 0 });
    const g = groups.get(key);
    g.found++;
    if (g.queued >= PER_TEMPLATE) {
      overflow.push(n);
      return;
    }
    g.queued++;
    queue.push(n);
  };
  const noteLinks = (page, doc) => {
    for (const a of tagsNamed(doc, 'a')) {
      const href = (a.attrs.href || '').trim();
      if (!href || /^(#|mailto:|tel:|javascript:|data:|sms:|whatsapp:)/i.test(href)) continue;
      const u = resolveUrl(href, page.finalUrl);
      if (!u) continue;
      let n;
      try {
        n = normalize(u);
      } catch {
        continue;
      }
      const internal = new URL(n).origin === origin;
      if (!out.links.has(n)) out.links.set(n, { url: n, internal, from: new Set() });
      out.links.get(n).from.add(page.finalUrl);
      if (internal) consider(n);
    }
  };

  // The home page was already loaded
  const home = readPage(normalize(ctx.page.url), { final: ctx.page, chain: ctx.chain }, sitemapSet);
  seen.add(home.page.url);
  groups.set(home.page.group, { key: home.page.group, found: 1, queued: 1 });
  out.pages.push(home.page);
  if (home.doc) noteLinks(home.page, home.doc);
  for (const u of out.sitemapUrls) consider(u);

  // A single-page app has few or no links in its HTML. With --browser, use the links the browser sees.
  if (ctx.opts.browser && queue.length < 3) {
    const br = await runBrowser(ctx);
    const before = queue.length;
    for (const l of br.inspect?.links || []) {
      let n;
      try {
        n = normalize(l);
      } catch {
        continue;
      }
      const internal = new URL(n).origin === origin;
      if (!out.links.has(n)) out.links.set(n, { url: n, internal, from: new Set() });
      out.links.get(n).from.add(home.page.finalUrl);
      if (internal) consider(n);
    }
    out.fromBrowser = queue.length - before;
  }

  // Breadth-first, a few pages at a time
  while (out.pages.length < limit) {
    if (!queue.length) {
      if (!overflow.length) break;
      // Spare room: more pages of the sampled templates, taking turns between templates.
      const take = interleaveByGroup(overflow).slice(0, limit - out.pages.length);
      const picked = new Set(take);
      overflow.splice(0, overflow.length, ...overflow.filter((u) => !picked.has(u)));
      for (const u of take) groups.get(templateGroup(u)).queued++;
      queue.push(...take);
    }
    const batch = queue.splice(0, Math.min(4, limit - out.pages.length));
    const navs = await pool(batch, 4, (u) => client.follow(u, { maxBytes: 3_000_000, headers: { accept: 'text/html,application/xhtml+xml' } }, 5));
    batch.forEach((u, i) => {
      const { page, doc } = readPage(u, navs[i], sitemapSet);
      out.pages.push(page);
      if (doc && new URL(page.finalUrl).origin === origin) noteLinks(page, doc);
    });
  }
  out.skipped.limit = queue.length;
  out.skipped.template = overflow.length;
  out.groups = [...groups.values()].map((g) => ({
    key: g.key,
    label: templateLabel(g.key),
    found: g.found,
    checked: out.pages.filter((p) => p.group === g.key).length,
  }));

  // Where does every link go?
  const crawled = new Map();
  for (const p of out.pages) {
    crawled.set(p.url, p);
    crawled.set(normalize(p.finalUrl), p);
  }
  const headCheck = async (u, timeout) => {
    let nav = await client.follow(u, { method: 'HEAD', timeout }, 5);
    // Some servers answer HEAD wrongly (404 or 405 while GET works), so confirm with GET.
    if ([400, 403, 404, 405, 410, 501].includes(nav.final.status) || nav.final.error) nav = await client.follow(u, { maxBytes: 2048, timeout }, 5);
    return {
      status: nav.final.status,
      error: nav.final.error || null,
      redirects: nav.chain.length - 1,
      finalUrl: nav.final.url,
      claimable: nav.final.status >= 400 ? claimableService(nav.final.url, nav.final.text, nav.final) : null,
    };
  };
  const toCheck = [];
  for (const l of out.links.values()) {
    const p = crawled.get(l.url);
    if (p) Object.assign(l, { status: p.status, error: p.error, redirects: p.redirects, finalUrl: p.finalUrl });
    else toCheck.push(l);
  }
  const internal = toCheck.filter((l) => l.internal && !UNSAFE.test(l.url)).slice(0, Math.min(150, limit * 4));
  const external = ctx.opts.offline ? [] : toCheck.filter((l) => !l.internal && /^https?:/i.test(l.url)).slice(0, 30);
  await pool(internal, 4, async (l) => Object.assign(l, await headCheck(l.url, 10000)));
  await pool(external, 4, async (l) => Object.assign(l, await headCheck(l.url, 8000)));

  // Sitemap addresses that were not crawled
  const extraSm = out.sitemapUrls.filter((u) => {
    try {
      return !crawled.has(normalize(u)) && new URL(u).origin === origin;
    } catch {
      return false;
    }
  }).slice(0, 50);
  out.sitemapChecks = new Map();
  for (const p of out.pages) if (p.inSitemap) out.sitemapChecks.set(p.url, { status: p.status, redirects: p.redirects, noindex: !!p.noindex });
  await pool(extraSm, 4, async (u) => out.sitemapChecks.set(normalize(u), await headCheck(u, 10000)));

  return out;
}
