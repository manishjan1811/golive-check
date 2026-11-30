// The exposures pack: more leaked config files, backups, debug pages and unfinished installers.
// The probes live in data/exposures.json, converted from nuclei-templates (MIT, ProjectDiscovery)
// by scripts/build-exposures.mjs. Only GET requests, and at most BUDGET of them by default.
import { readFileSync } from 'node:fs';
import { NOTES, pool, plural, formatBytes } from '../util.js';
import { CHALLENGE } from '../http.js';

export const group = { id: 'exposures', name: 'Exposed configs & setup pages' };

export const BUDGET = 60; // extra requests in the default mode
const MAX_BYTES = 65536;
const ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

// One result per kind of finding.
export const CATEGORIES = [
  { id: 'configs', title: 'Config and password files', learn: `${NOTES}/pages/cicd/exposed-secrets.html` },
  { id: 'backups', title: 'Backups, state files and logs', learn: `${NOTES}/pages/cicd/exposed-secrets.html` },
  { id: 'debug', title: 'Debug pages and consoles', learn: `${NOTES}/pages/guide/tech-stack-fingerprinting.html` },
  { id: 'installers', title: 'Unfinished installers', learn: null },
];

let pack = null;
const defaultPack = () => (pack ||= loadPack());

/** data/exposures.json with its regexes compiled. */
export function loadPack(file = new URL('../../data/exposures.json', import.meta.url)) {
  const data = JSON.parse(readFileSync(file, 'utf8'));
  for (const p of data.probes) {
    for (const m of [...p.all, ...p.any, ...p.none]) {
      if (!m.regex) continue;
      m.re = m.regex.map((r) => new RegExp(r.source, r.flags));
      m.needles = m.regex.map((r) => needle(r.source, r.flags));
    }
  }
  return data;
}

/**
 * The longest plain text every match of a regex must contain, or null. A regex is only run when
 * its text is on the page: JavaScript regexes can be slow on big pages, Go's (RE2) never are.
 */
export function needle(source, flags = '') {
  let depth = 0;
  for (let k = 0; k < source.length; k++) {
    const c = source[k];
    if (c === '\\') k++;
    else if (c === '[') k = classEnd(source, k);
    else if (c === '(') depth++;
    else if (c === ')') depth--;
    else if (c === '|' && depth === 0) return null; // alternatives: no single text is required
  }
  let best = '';
  let run = '';
  const end = () => {
    if (run.length > best.length) best = run;
    run = '';
  };
  for (let k = 0; k < source.length; k++) {
    const c = source[k];
    let lit = null;
    if (c === '\\') {
      const e = source[++k];
      if (/[^a-zA-Z0-9]/.test(e)) lit = e;
    } else if (c === '[') k = classEnd(source, k);
    else if (c === '(') {
      depth++;
      end();
    } else if (c === ')') depth--;
    else if (depth === 0 && !/[.^$*+?{}|]/.test(c)) lit = c;
    if (lit === null || depth > 0) {
      end();
      continue;
    }
    const q = source[k + 1] || '';
    if (q === '?' || q === '*' || /^\{0[,}]/.test(source.slice(k + 1))) end(); // this character may be missing
    else {
      run += lit;
      if (q === '+' || q === '{') end();
    }
  }
  end();
  if (best.length < 3) return null;
  return flags.includes('i') ? best.toLowerCase() : best;
}
function classEnd(s, k) {
  let j = k + 1;
  if (s[j] === '^') j++;
  if (s[j] === ']') j++;
  for (; j < s.length && s[j] !== ']'; j++) if (s[j] === '\\') j++;
  return j;
}

/** Run one of a matcher's regexes, skipping it when its required text is not on the page. */
export function execRegex(m, k, text) {
  const n = m.needles?.[k];
  if (n && !(m.re[k].flags.includes('i') ? text.toLowerCase() : text).includes(n)) return null;
  return m.re[k].exec(text);
}

const TYPES = { json: 'json', tfstate: 'json', zip: 'binary', gz: 'binary', tgz: 'binary', tar: 'binary', '7z': 'binary', rar: 'binary', db: 'binary', sqlite: 'binary', sqlite3: 'binary' };
const PAGE_EXT = /\.(html?|php\d?|aspx?|jsp|do|action|cgi|cfm|pl)$/i;
/** What a real hit at this path looks like: "html" (any page), "json", "binary" or "text" (never HTML). */
export function expectedType(path) {
  const p = path.split('?')[0];
  if (p.endsWith('/')) return 'html';
  const segs = p.split('/').filter(Boolean);
  const last = segs[segs.length - 1] || '';
  if (PAGE_EXT.test(last)) return 'html';
  const ext = last.includes('.') ? last.slice(last.lastIndexOf('.') + 1).toLowerCase() : '';
  if (TYPES[ext]) return TYPES[ext];
  if (ext || segs.some((x) => x.startsWith('.'))) return 'text'; // a file, or anything in a .folder
  return 'html'; // an app route such as /actuator/mappings: no file type to go by
}

// ---------- what the site runs on ----------
const RUNTIMES = ['php', 'java', 'python', 'node', 'aspnet', 'ruby', 'go'];

/** Stack tags from what GoLive already saw: headers, cookies, the home page, the 404 page and the JS. */
export function detectStacks(ctx) {
  const s = new Set();
  const site = ctx.site || {};
  const h = ctx.page?.headers || {};
  const server = `${h['x-powered-by'] || ''} ${h.server || ''}`;
  const pages = [ctx.page, ctx.notFound, ...(ctx.chain || [])].filter(Boolean);
  const cookies = new Set(pages.flatMap((r) => (r.cookies || []).map((c) => c.split('=')[0].trim().toLowerCase())));
  const html = ctx.page?.text || '';
  const nf = ctx.notFound?.text || '';
  const js = (ctx.found?.js || []).map((f) => f.text).join('\n');
  const add = (tag, yes) => yes && s.add(tag);

  add('wordpress', site.cms === 'WordPress' || site.shop === 'WooCommerce');
  add('laravel', cookies.has('laravel_session') || (cookies.has('xsrf-token') && [...cookies].some((c) => c.endsWith('_session'))) || /\/livewire\/livewire(\.min)?\.js|wire:snapshot/.test(html));
  add('php', s.has('wordpress') || s.has('laravel') || ['Joomla', 'Drupal'].includes(site.cms) || site.shop === 'Magento' || /PHP/i.test(server) || cookies.has('phpsessid') || /\.php(?:[?"'#]|$)/m.test(html));
  add('spring', !!h['x-application-context'] || /Whitelabel Error Page/.test(nf) || /"timestamp"\s*:[^}]*"status"\s*:\s*404\s*,\s*"error"\s*:\s*"Not Found"/.test(nf));
  add('java', s.has('spring') || cookies.has('jsessionid') || /Apache-Coyote|Tomcat|Jetty|JBoss|WildFly|GlassFish|WebLogic/i.test(server) || /\.(?:jsp|do)(?:[?"'#]|$)/m.test(html));
  add('spring', s.has('java')); // Spring Boot is the usual Java web stack
  add('django', cookies.has('csrftoken') || /csrfmiddlewaretoken/.test(html));
  add('python', s.has('django') || /WSGIServer|gunicorn|uvicorn|Werkzeug|Python/i.test(server));
  add('next', site.framework === 'Next.js');
  add('vite', site.framework === 'Vite' || site.framework === 'SvelteKit');
  add('js', !!site.framework && !['Hugo', 'Jekyll'].includes(site.framework));
  add('node', s.has('next') || ['Nuxt', 'SvelteKit', 'Astro'].includes(site.framework) || /Express|Next\.js|Nuxt/i.test(server) || cookies.has('connect.sid'));
  add('aspnet', !!h['x-aspnet-version'] || /ASP\.NET|Microsoft-IIS/i.test(server) || cookies.has('asp.net_sessionid') || [...cookies].some((c) => c.startsWith('.aspnetcore')) || /__VIEWSTATE|\.aspx(?:[?"'#]|$)/m.test(html));
  add('ruby', /Phusion Passenger|Puma|Rails/i.test(server) || !!h['x-runtime']);
  add('graphql', /graphql/i.test(html) || /graphql/i.test(js) || (ctx.results || []).some((r) => r.id === 'doors.graphql' && r.status === 'fail'));
  add('static', ['github-pages', 'netlify'].includes(ctx.platform) || (ctx.platform === 'vercel' && !s.has('next')));
  return s;
}

/**
 * Which probes to send. default: tier A, tier B for the stacks found, tier C for the runtime found
 * (or every runtime when none is known and the host is not static), at most `budget` requests.
 * full: everything. off: nothing. Home-page probes cost no request, so they always run.
 */
export function selectProbes(probes, { mode = 'default', stacks = new Set(), budget = BUDGET } = {}) {
  if (mode === 'off') return { run: [], skipped: [...probes], requests: 0 };
  const runtimeKnown = RUNTIMES.some((r) => stacks.has(r));
  const sent = new Set(); // probes that ask for the same address share one request
  const fresh = (p) => p.paths.filter((x) => x !== '/' && !sent.has(requestKey(p, x)));
  const wanted = (p) => {
    if (mode === 'full' || p.paths.every((x) => x === '/')) return true;
    if (p.full) return false;
    if (p.tier === 'A') return true;
    if (p.tier === 'B') return stacks.has(p.stack);
    return stacks.has(p.stack) || (!runtimeKnown && !stacks.has('static'));
  };
  const tiers = ['A', 'B', 'C'];
  const ordered = probes.filter(wanted).sort((a, b) => tiers.indexOf(a.tier) - tiers.indexOf(b.tier));
  const run = [];
  for (const p of ordered) {
    const cost = fresh(p);
    if (mode !== 'full' && sent.size + cost.length > budget) continue;
    for (const x of cost) sent.add(requestKey(p, x));
    run.push(p);
  }
  return { run, skipped: probes.filter((p) => !run.includes(p)), requests: sent.size };
}
const requestKey = (p, path) => `${path} ${p.accept || ''} ${p.follow || 0}`;

// ---------- matching ----------
const canon = (k) => k.replace(/(^|-)([a-z])/g, (m, d, c) => d + c.toUpperCase());
function headerText(r) {
  const lines = [`HTTP/1.1 ${r.status}`];
  for (const [k, v] of Object.entries(r.headers || {})) if (k !== 'set-cookie') lines.push(`${canon(k)}: ${v}`);
  for (const c of r.cookies || []) lines.push(`Set-Cookie: ${c}`);
  return lines.join('\r\n');
}

const forms = (s) => [...new Set([s, s.replace(/\//g, '\\/'), encodeURIComponent(s), s.replace(/&/g, '&amp;')])];
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');

/**
 * The body with the requested address cut out, so an error page that only repeats the address
 * ("/_debugbar/open was not found") cannot match. Longer paths that start the same way stay.
 */
export function withoutEcho(text, path, url) {
  if (!path || path === '/') return text;
  let out = text;
  if (url) for (const f of forms(url)) out = out.split(f).join(' ');
  const paths = [path];
  try {
    const u = new URL(url);
    paths.push(u.pathname + u.search);
  } catch {
    /* no final address */
  }
  for (const p of new Set(paths)) {
    for (const f of forms(p)) out = out.replace(new RegExp(`(?<![\\w.~%-])${escapeRe(f)}(?![\\w~%-]|[./]\\w)`, 'g'), ' ');
  }
  return out;
}

/** Hide values in a matched snippet: keep names (APP_KEY=, "NEXT_PUBLIC_URL":) but never the value. */
export function maskMatch(s) {
  const name = (v) => /^[A-Z][A-Z0-9_]*$/.test(v);
  return String(s)
    .replace(/\s+/g, ' ')
    .slice(0, 120)
    .replace(/([=:]\s*)(["'])([^"'\n]*)\2/g, (m, p, q, v) => (name(v) ? m : `${p}${q}***${q}`))
    .replace(/([=:]\s*)([^\s"',;{}[\]*][^\s"',;{}[\]]{3,})/g, (m, p, v) => (name(v) ? m : `${p}***`))
    .replace(/[A-Za-z0-9+/_.-]{24,}/g, (v) => (name(v) ? v : '***'));
}

function testMatcher(m, parts, r, found) {
  if (m.binary) {
    const hits = m.binary.filter((x) => r.buf.includes(Buffer.from(x, 'hex')));
    const ok = m.condition === 'and' ? hits.length === m.binary.length : hits.length > 0;
    if (ok && found) found.push(...hits.map((x) => `file signature 0x${x.slice(0, 16)}`));
    return ok;
  }
  let text = parts[m.part] ?? '';
  if (m.case_insensitive) text = text.toLowerCase();
  if (m.words) {
    const hits = m.words.filter((w) => text.includes(w));
    const ok = m.condition === 'and' ? hits.length === m.words.length : hits.length > 0;
    if (ok && found && m.part !== 'header' && m.part !== 'content_type') found.push(...hits.map((w) => `“${w.slice(0, 40)}”`));
    return ok;
  }
  const res = m.re.map((re, k) => execRegex(m, k, text));
  const ok = m.condition === 'and' ? res.every(Boolean) : res.some(Boolean);
  if (ok && found) found.push(...res.filter(Boolean).map((x) => `“${maskMatch(x[0])}”`));
  return ok;
}

/** Do the template's own matchers hold for this response? Returns what matched, or null. */
export function matchProbe(probe, r, path) {
  if (!probe.status.includes(r.status)) return null;
  const body = withoutEcho(r.text || '', path, r.url);
  const header = headerText(r);
  const parts = { body, header, content_type: r.headers?.['content-type'] || '', all: `${header}\r\n\r\n${body}` };
  const found = [];
  if (!probe.all.every((m) => testMatcher(m, parts, r, found))) return null;
  if (probe.any.length && !probe.any.some((m) => testMatcher(m, parts, r, found))) return null;
  if (probe.none.some((m) => testMatcher(m, parts, r, null))) return null;
  return [...new Set(found)].slice(0, 4);
}

export function looksHtml(r) {
  const head = (r.text || '').slice(0, 2048).replace(/^\uFEFF/, '').trimStart();
  if (/^(?:<\?xml[^>]*>\s*)?(?:<!--[\s\S]*?-->\s*)*<(?:!doctype\s+html|html|head|body|meta|title|script|div|link|style|noscript)[\s>/]/i.test(head)) return true;
  if (/<html[\s>]/i.test(head)) return true;
  return /text\/html/i.test(r.headers?.['content-type'] || '') && /<(?:[a-z][a-z0-9]*|!doctype)[\s>/]/i.test(head);
}

const tokens = (text, path) => {
  let t = withoutEcho(String(text || '').slice(0, 32768), path).replace(/golive-check-missing-[0-9a-f]+/g, ' ');
  if (path && path !== '/') t = t.split(path.slice(1)).join(' ');
  return new Set(t.toLowerCase().match(/[a-z0-9_]{3,}/g) || []);
};
const baseTokens = new WeakMap();
/** True when `r` is the same page as `base` (the 404 page or the home page), give or take the address. */
export function samePage(r, base, path) {
  if (!base || base.error || !base.text) return false;
  if (r.text === base.text) return true;
  if (!baseTokens.has(base)) baseTokens.set(base, tokens(base.text, null));
  const a = tokens(r.text, path);
  const b = baseTokens.get(base);
  if (!a.size || !b.size) return false;
  let both = 0;
  for (const x of a) if (b.has(x)) both++;
  return both / (a.size + b.size - both) >= 0.85;
}

/**
 * The template's matchers plus GoLive's own guards: no firewall pages, no empty answers,
 * no HTML where a file is expected, and nothing that looks like the site's 404 or home page.
 */
export function judge(probe, r, path, baselines = []) {
  if (!r || r.error || !probe.status.includes(r.status)) return null;
  const text = r.text || '';
  if (!r.buf?.length || !text.trim()) return null;
  if (CHALLENGE.test(text.slice(0, 8192))) return null;
  if (path !== '/') {
    const type = probe.expect || expectedType(path);
    if (type !== 'html' && looksHtml(r)) return null;
    if (type === 'json' && !/^\s*[[{]/.test(text.replace(/^\uFEFF/, ''))) return null;
    if (baselines.some((b) => samePage(r, b, path))) return null;
  }
  return matchProbe(probe, r, path);
}

// ---------- the check ----------
async function fetchProbe(ctx, probe, path) {
  if (path === '/') return ctx.page;
  const opts = { maxBytes: MAX_BYTES, cache: false, ...(probe.accept ? { headers: { accept: probe.accept } } : {}) };
  let r = await ctx.client.request(ctx.origin + path, opts);
  // Some templates follow a redirect or two (/install → /install/); only inside the same site.
  for (let hop = 0; hop < (probe.follow || 0) && r.status >= 300 && r.status < 400 && r.location; hop++) {
    if (!r.location.startsWith(`${ctx.origin}/`)) break;
    r = await ctx.client.request(r.location, opts);
  }
  return r;
}

const shortUrl = (ctx, r, path) => (path === '/' ? ctx.page.url : r.url || ctx.origin + path);
const STACK_NAME = { wordpress: 'WordPress', laravel: 'Laravel', php: 'PHP', spring: 'Spring', java: 'Java', django: 'Django', python: 'Python', next: 'Next.js', vite: 'Vite', node: 'Node.js', aspnet: 'ASP.NET', ruby: 'Ruby', graphql: 'GraphQL' };

export async function run(ctx, add) {
  const mode = ctx.opts?.exposures || 'default';
  const title = 'Leaked configs, debug pages and installers';
  if (mode === 'off') {
    add({ id: 'exposures.probes', title, status: 'skip', summary: 'Turned off with --exposures off' });
    return;
  }
  let data;
  try {
    data = defaultPack();
  } catch (e) {
    add({ id: 'exposures.probes', title, status: 'skip', summary: `Could not read data/exposures.json: ${e.message}` });
    return;
  }
  const stacks = detectStacks(ctx);
  const { run: probes, skipped, requests } = selectProbes(data.probes, { mode, stacks });

  // One request per address, even when several probes look at it.
  const sent = new Map();
  const get = (p, path) => {
    const key = requestKey(p, path);
    if (!sent.has(key)) sent.set(key, fetchProbe(ctx, p, path));
    return sent.get(key);
  };
  const tasks = probes.flatMap((p) => p.paths.map((path) => ({ p, path })));
  // Compare with the 404 page and the home page; but when the home page is itself the exposure
  // (a site whose home redirects to its installer), it cannot be used to rule the probe out.
  const baselines = (p) => (matchProbe(p, ctx.page, '/') ? [ctx.notFound] : [ctx.notFound, ctx.page]);
  const results = await pool(tasks, 6, async ({ p, path }) => {
    const r = await get(p, path);
    const found = judge(p, r, path, baselines(p));
    return found ? { p, path, r, found } : null;
  });

  const hits = new Map();
  for (const h of results.filter(Boolean)) {
    if (!hits.has(h.p.name)) hits.set(h.p.name, []);
    hits.get(h.p.name).push(h);
  }
  for (const cat of CATEGORIES) {
    const found = [...hits.values()].filter((list) => list[0].p.cat === cat.id).sort((a, b) => ORDER[a[0].p.level] - ORDER[b[0].p.level]);
    if (!found.length) continue;
    const names = found.map((l) => l[0].p.name);
    const fixes = [...new Set(found.map((l) => l[0].p.fix))];
    add({
      id: `exposures.${cat.id}`,
      title: cat.title,
      level: found[0][0].p.level,
      status: 'fail',
      summary: `Anyone can open: ${names.slice(0, 3).join(', ')}${names.length > 3 ? ` and ${names.length - 3} more` : ''}`,
      evidence: found.flat().slice(0, 12).map((h) => `${shortUrl(ctx, h.r, h.path)} (${h.r.status}, ${formatBytes(h.r.size ?? h.r.buf.length)}${h.r.truncated ? '+' : ''}): ${h.found.join(', ')}`),
      why: found[0][0].p.why,
      fix: fixes.length === 1 ? fixes[0] : found.slice(0, 4).map((l) => `${l[0].p.name}: ${l[0].p.fix}`).join('  '),
      learn: cat.learn,
    });
  }
  if (!hits.size) {
    // A clean result means something only if the site really answered.
    const answers = await Promise.all(sent.values());
    const blocked = answers.filter((r) => r.error || ([403, 429, 503].includes(r.status) && CHALLENGE.test(r.text.slice(0, 8192))));
    if (answers.length && blocked.length > answers.length / 2) {
      const why = blocked.find((r) => r.error)?.error;
      add({ id: 'exposures.probes', title, status: 'skip', summary: why ? `Could not test most addresses: ${why}` : 'A firewall or bot check answered most requests, so the real files could not be checked' });
      return;
    }
    const seen = [...stacks].map((x) => STACK_NAME[x]).filter(Boolean);
    const more = skipped.length && mode !== 'full' ? ` ${plural(skipped.length, 'more check')} run with --exposures full.` : '';
    add({
      id: 'exposures.probes',
      title,
      level: 'critical',
      status: 'pass',
      summary: `None of the ${plural(requests, 'address', 'addresses')} we tried (config and password files, backups, logs, debug pages, unfinished installers) is open${seen.length ? `, picked for ${seen.join(', ')}` : ''}.${more}`,
    });
  }
}
