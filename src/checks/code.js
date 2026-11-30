import { links } from '../html.js';
import { NPM_NAME, packagesFromUrls, osvLookup, SEVERITY_LEVEL } from '../osv.js';
import { detectLibraries, endOfLife, retireLibraries } from '../retire.js';
import { NOTES, mask, pool, resolveUrl, sameSite, shortPath, formatBytes, plural, around } from '../util.js';

export const group = { id: 'code', name: 'Keys & code' };

const LEARN_SECRETS = `${NOTES}/pages/cicd/exposed-secrets.html`;
const LEARN_SUPABASE = `${NOTES}/pages/cloud/supabase-firebase.html`;

const ROTATE = 'Removing it from the code is not enough, because it is already public: revoke or rotate it first.';

// Patterns for keys that must never reach a browser. Each one is specific
// enough that a match is almost never a false alarm.
export const SECRET_RULES = [
  { id: 'aws', name: 'AWS access key', re: /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g, level: 'critical',
    fix: `${ROTATE} Delete the key in AWS IAM and create a new one. Call AWS from your server, never from the browser.` },
  { id: 'stripe', name: 'Stripe secret key', re: /\b((?:sk|rk)_live_[0-9a-zA-Z]{20,})\b/g, level: 'critical',
    fix: `${ROTATE} Roll the key in Stripe → Developers → API keys. Only the publishable key (pk_live_) belongs in the browser.` },
  { id: 'stripe-test', name: 'Stripe test secret key', re: /\b(sk_test_[0-9a-zA-Z]{20,})\b/g, level: 'medium',
    fix: 'Even test keys should stay on the server. Roll it in Stripe → Developers → API keys.' },
  { id: 'openai', name: 'OpenAI API key', re: /\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})/g, level: 'critical',
    fix: `${ROTATE} Revoke it at platform.openai.com → API keys. Call OpenAI from a server or edge function.` },
  { id: 'anthropic', name: 'Anthropic API key', re: /\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{20,})/g, level: 'critical',
    fix: `${ROTATE} Revoke it in the Claude Console → API keys. Call the API from your server.` },
  { id: 'supabase-secret', name: 'Supabase secret key', re: /\b(sb_secret_[A-Za-z0-9_-]{20,})/g, level: 'critical',
    fix: `${ROTATE} Delete it in Supabase → Project Settings → API Keys and create a new one. Use it only on the server or in Edge Functions.` },
  { id: 'github', name: 'GitHub token', re: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b/g, level: 'critical',
    fix: `${ROTATE} Revoke it in GitHub → Settings → Developer settings → Tokens.` },
  { id: 'gitlab', name: 'GitLab token', re: /\b(glpat-[A-Za-z0-9_-]{20,})\b/g, level: 'critical', fix: `${ROTATE} Revoke it in GitLab → Access tokens.` },
  { id: 'npm', name: 'npm token', re: /\b(npm_[A-Za-z0-9]{36})\b/g, level: 'critical', fix: `${ROTATE} Revoke it on npmjs.com → Access Tokens.` },
  { id: 'slack', name: 'Slack token', re: /\b(xox[baprs]-[A-Za-z0-9-]{10,})\b/g, level: 'critical', fix: `${ROTATE} Revoke it in your Slack app settings.` },
  { id: 'sendgrid', name: 'SendGrid API key', re: /\b(SG\.[\w-]{22}\.[\w-]{43})\b/g, level: 'critical', fix: `${ROTATE} Delete it in SendGrid → Settings → API Keys.` },
  { id: 'private-key', name: 'Private key', re: /(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)/g, level: 'critical',
    fix: `${ROTATE} Make a new key pair and remove the old one wherever it is trusted.` },
  { id: 'slack-webhook', name: 'Slack webhook', re: /(https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+)/g, level: 'high',
    fix: 'Anyone can post messages into your Slack with it. Delete the webhook and send messages from your server instead.' },
  { id: 'discord-webhook', name: 'Discord webhook', re: /(https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[\w-]+)/g, level: 'high',
    fix: 'Anyone can post into your Discord channel with it. Delete the webhook and send messages from your server instead.' },
  { id: 'telegram', name: 'Telegram bot token', re: /\b(\d{8,10}:AA[A-Za-z0-9_-]{33})\b/g, level: 'high', fix: `${ROTATE} Use /revoke with @BotFather.` },
  { id: 'mailchimp', name: 'Mailchimp API key', re: /\b([0-9a-f]{32}-us\d{1,2})\b/g, level: 'high', fix: `${ROTATE} Delete it in Mailchimp → Account → Extras → API keys.` },
  { id: 'huggingface', name: 'Hugging Face token', re: /\b(hf_[A-Za-z0-9]{34,})\b/g, level: 'high', fix: `${ROTATE} Revoke it in Hugging Face → Settings → Access Tokens.` },
  { id: 'database-url', name: 'Database password (connection string)',
    re: /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver):\/\/[^\s:@"'`/<>]+:(?!password@|pass@|secret@|changeme@|\*+@|xxx+@|<|\$\{)[^\s@"'`/<>]+@[^\s"'`<>]+)/gi, level: 'critical',
    fix: `${ROTATE} Change the database password, and keep connection strings only in server-side settings.` },
  { id: 'braintree', name: 'PayPal / Braintree access token', re: /(access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32})/g, level: 'critical',
    fix: `${ROTATE} Revoke it in the PayPal / Braintree control panel and create a new one for your server only.` },
  { id: 'facebook-token', name: 'Facebook access token', re: /\b(EAA[A-Za-z0-9]{80,})/g, level: 'high',
    fix: `${ROTATE} Invalidate it in Meta for Developers (reset the app secret, or log the user or page out).` },
  { id: 'google-oauth-token', name: 'Google OAuth access token', re: /\b(ya29\.[0-9A-Za-z_-]{30,})/g, level: 'high',
    fix: `${ROTATE} Revoke it at myaccount.google.com → Security → Third-party access, or in Google Cloud.` },
  { id: 'office-webhook', name: 'Microsoft Teams / Outlook webhook',
    re: /(https:\/\/(?:outlook\.office(?:365)?\.com|[a-z0-9-]+\.webhook\.office\.com)\/webhook(?:b2)?\/[^\s"'`<>]{20,})/g, level: 'high',
    fix: 'Anyone can post messages into your Teams or Outlook channel with it. Delete the webhook and send messages from your server instead.' },
];

const cmp = (a, b) => {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < 3; i++) if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) < (pb[i] || 0) ? -1 : 1;
  return 0;
};

// Libraries with well-known security bugs in old versions. `old(v)` is true for a risky version.
export const LIBRARIES = [
  { name: 'jQuery', level: 'medium', old: (v) => cmp(v, '3.5.0') < 0,
    re: [/\/jquery[.-](\d+\.\d+\.\d+)(?:\.min|\.slim)*\.js/i, /\/jquery@(\d+\.\d+\.\d+)/i, /\/jquery\/(\d+\.\d+\.\d+)\/jquery/i, /\/jquery(?:\.min)?\.js\?ver=(\d+\.\d+\.\d+)/i, /jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)/],
    why: 'jQuery before 3.5.0 has known XSS bugs (CVE-2020-11022, CVE-2020-11023).' },
  { name: 'jQuery UI', level: 'medium', old: (v) => cmp(v, '1.13.0') < 0,
    re: [/jquery-ui[.@-](\d+\.\d+\.\d+)/i, /jqueryui\/(\d+\.\d+\.\d+)\//i, /jQuery UI - v(\d+\.\d+\.\d+)/],
    why: 'jQuery UI before 1.13.0 has known XSS bugs (CVE-2021-41182, 41183, 41184).' },
  { name: 'Bootstrap', level: 'low', old: (v) => cmp(v, '3.4.1') < 0 || (v.startsWith('4.') && cmp(v, '4.3.1') < 0),
    re: [/bootstrap[@/-](\d+\.\d+\.\d+)/i, /Bootstrap v(\d+\.\d+\.\d+)/],
    why: 'This Bootstrap version has a known XSS bug in tooltips and popovers (CVE-2019-8331).' },
  { name: 'AngularJS', level: 'medium', old: (v) => v.startsWith('1.'),
    re: [/angularjs\/(1\.\d+\.\d+)\//i, /\/angular@(1\.\d+\.\d+)/i, /AngularJS v(1\.\d+\.\d+)/, /angular(?:\.min)?\.js\?ver=(1\.\d+\.\d+)/i],
    why: 'AngularJS (version 1) gets no security fixes since January 2022.' },
  { name: 'Lodash', level: 'low', old: (v) => cmp(v, '4.17.21') < 0,
    re: [/lodash[@/-](\d+\.\d+\.\d+)/i, /lodash\.js\/(\d+\.\d+\.\d+)\//i],
    why: 'Lodash before 4.17.21 has known prototype-pollution and code-injection bugs.' },
  { name: 'Moment.js', level: 'low', old: (v) => cmp(v, '2.29.4') < 0,
    re: [/moment\.js\/(\d+\.\d+\.\d+)\//i, /\/moment@(\d+\.\d+\.\d+)/i, /\/\/! version : (\d+\.\d+\.\d+)\s*\n\/\/! authors : Tim Wood/],
    why: 'Moment.js before 2.29.4 has known ReDoS bugs, and the library is no longer developed.' },
  { name: 'Handlebars', level: 'medium', old: (v) => cmp(v, '4.7.7') < 0,
    re: [/handlebars[@/.-]v?(\d+\.\d+\.\d+)/i, /@license handlebars v(\d+\.\d+\.\d+)/i],
    why: 'Handlebars before 4.7.7 has known prototype-pollution bugs that can lead to XSS.' },
  { name: 'DOMPurify', level: 'medium', old: (v) => cmp(v, '2.5.4') < 0 || (v.startsWith('3.') && cmp(v, '3.1.3') < 0),
    re: [/dompurify[@/](\d+\.\d+\.\d+)/i, /DOMPurify (\d+\.\d+\.\d+)/],
    why: 'This DOMPurify version can be bypassed (CVE-2024-45801), so it may not stop XSS.' },
  { name: 'Vue', level: 'low', old: (v) => v.startsWith('2.'),
    re: [/\/vue@(2\.\d+\.\d+)/i, /vue\/(2\.\d+\.\d+)\//i, /Vue\.js v(2\.\d+\.\d+)/],
    why: 'Vue 2 reached end of life in December 2023 and gets no security fixes.' },
];

// Script CDNs taken over to serve malware: polyfill.io in 2024, and the domains run by the
// same group (bootcdn, bootcss, staticfile and their ad domains).
export const HIJACKED_CDN = /(^|\.)(polyfill\.io|polyfill\.com|bootcdn\.net|bootcss\.com|staticfile\.net|staticfile\.org|unionadjs\.com|xhsbpza\.com|union\.macoms\.la|newcrbpc\.com)$/i;

const STATIC_CDN = /^(cdnjs\.cloudflare\.com|cdn\.jsdelivr\.net|unpkg\.com|code\.jquery\.com|ajax\.googleapis\.com|stackpath\.bootstrapcdn\.com|maxcdn\.bootstrapcdn\.com|cdn\.datatables\.net|ajax\.aspnetcdn\.com)$/i;

/** Find old libraries in script addresses and file contents. Returns [{ lib, version, where }]. */
export function findLibraries(sources) {
  const out = [];
  for (const s of sources) {
    for (const lib of LIBRARIES) {
      for (const re of lib.re) {
        const m = s.text.match(re);
        if (m && !out.some((o) => o.lib === lib && o.version === m[1])) out.push({ lib, version: m[1], where: s.label });
      }
    }
  }
  return out;
}

const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g;
const GOOGLE_KEY_RE = /\b(AIza[0-9A-Za-z_-]{35})\b/g;
const SECRET_ENV_RE = /\b((?:VITE|NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|PUBLIC)_[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|PASSWD)[A-Z0-9_]*)\b/g;
const SECRET_ASSIGN_RE = /["']?\b(?:client_secret|secret_key|api_secret|private_key|access_token_secret|clientSecret|secretKey|apiSecret)["']?\s*[:=]\s*["']([A-Za-z0-9_\-+/=.]{16,})["']/g;
const DEV_URL_RE = /\bhttps?:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0):\d{2,5}(?:\/[^\s"'`)<>\\]*)?|\bhttps?:\/\/[a-z0-9-]+\.ngrok(?:-free)?\.(?:io|app|dev)\b[^\s"'`)<>\\]*/g;

export function decodeJwt(token) {
  try {
    return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

/** Find leaked secrets in one piece of text. Returns [{ rule, value, note }]. */
export function findSecrets(text) {
  const out = [];
  for (const rule of SECRET_RULES) {
    for (const m of text.matchAll(rule.re)) out.push({ rule, value: m[1] });
  }
  for (const m of text.matchAll(JWT_RE)) {
    const p = decodeJwt(m[0]);
    if (p?.role === 'service_role') {
      out.push({
        rule: {
          id: 'supabase-service-role',
          name: 'Supabase service_role key',
          level: 'critical',
          fix: `${ROTATE} In Supabase → Project Settings → API Keys, disable the legacy service_role key (or rotate the JWT secret) and use the new secret key only on the server or in Edge Functions.`,
          learn: LEARN_SUPABASE,
        },
        value: m[0],
        note: 'role: service_role',
      });
    }
  }
  for (const m of text.matchAll(GOOGLE_KEY_RE)) {
    const near = text.slice(Math.max(0, m.index - 500), m.index + 500);
    if (/authDomain|firebaseapp\.com|projectId/.test(near)) continue; // Firebase web config: public by design
    if (/generativelanguage\.googleapis\.com/.test(text)) {
      out.push({
        rule: { id: 'gemini', name: 'Gemini (Google AI) API key', level: 'high', fix: `${ROTATE} Delete it in Google AI Studio or Google Cloud → Credentials, and call Gemini from your server.` },
        value: m[1],
      });
    } else {
      out.push({
        rule: {
          id: 'google-key',
          name: 'Google API key',
          level: 'low',
          fix: 'Browser keys (for example for Maps) are normal, but restrict this one in Google Cloud → Credentials: allow only your domain and only the APIs you use.',
        },
        value: m[1],
      });
    }
  }
  return out;
}

/** Note Supabase and Firebase projects the site talks to. */
function noteBackends(text, found) {
  const sb = found.supabase;
  for (const m of text.matchAll(/https:\/\/([a-z0-9]{20})\.supabase\.co\b/g)) sb.urls.add(`https://${m[1]}.supabase.co`);
  for (const m of text.matchAll(JWT_RE)) {
    const p = decodeJwt(m[0]);
    if (p?.role === 'anon' && (p.iss === 'supabase' || p.ref)) sb.keys.set(m[0], { kind: 'anon', ref: p.ref || null });
  }
  for (const m of text.matchAll(/\b(sb_publishable_[A-Za-z0-9_-]{20,})/g)) sb.keys.set(m[1], { kind: 'publishable', ref: null });
  if (sb.urls.size) {
    for (const m of text.matchAll(/(?<!storage\s*)\.from\(\s*["'`]([A-Za-z_]\w{0,62})["'`]\s*\)/g)) sb.tables.add(m[1]);
    for (const m of text.matchAll(/storage\s*\.\s*from\(\s*["'`]([\w.-]{1,63})["'`]/g)) sb.buckets.add(m[1]);
    for (const m of text.matchAll(/\.rpc\(\s*["'`]([A-Za-z_]\w{0,62})["'`]/g)) sb.rpcs.add(m[1]);
  }
  const fb = found.firebase;
  for (const m of text.matchAll(/\b([a-z0-9-]+\.firebaseio\.com|[a-z0-9-]+\.[a-z0-9-]+\.firebasedatabase\.app)\b/g)) {
    fb.dbs.add(`https://${m[1]}`);
    fb.used = true;
  }
  for (const m of text.matchAll(/["']?storageBucket["']?\s*:\s*["']([a-z0-9.-]+\.(?:appspot\.com|firebasestorage\.app))["']/g)) {
    fb.buckets.add(m[1]);
    fb.used = true;
  }
  if (/firebaseapp\.com|firebase\.googleapis\.com/.test(text)) fb.used = true;
}

const CHUNK_RE = /\\?["'`]((?:\.{1,2}\/|\/)(?:[\w@~.-]+\/)*[\w@~.-]+\.m?js|(?:[\w@~.-]+\/)+[\w@~.-]+\.m?js)(?:\?[\w=&.-]*)?\\?["'`]/g;

/** Download the site's own JavaScript (and lazy chunks it points to). Runs once. */
export function collect(ctx) {
  if (!ctx.found.collected) ctx.found.collected = doCollect(ctx);
  return ctx.found.collected;
}

async function doCollect(ctx) {
  const { doc, client } = ctx;
  const seen = new Set();
  const queue = [];
  let thirdParty = 0;
  const nextJs = /\/_next\//.test(doc.html);
  const consider = (ref, base) => {
    const u = resolveUrl(ref, base);
    if (!u || seen.has(u) || u.includes('node_modules')) return;
    seen.add(u);
    if (!sameSite(u, ctx.host)) {
      thirdParty++;
      return;
    }
    queue.push(u);
  };
  const discover = (text, base) => {
    for (const m of text.matchAll(CHUNK_RE)) {
      const p = m[1];
      if (p.startsWith('./') || p.startsWith('../')) consider(p, base);
      else if (p.startsWith('/')) consider(p, ctx.origin);
      else if (nextJs && p.startsWith('static/')) consider(`/_next/${p}`, ctx.origin);
      else consider(`/${p}`, ctx.origin);
    }
  };
  for (const s of doc.scripts) {
    if (s.attrs.src) consider(s.attrs.src, ctx.page.url);
    else if (s.content) discover(s.content, ctx.page.url);
  }
  for (const l of [...links(doc, 'modulepreload'), ...links(doc, 'preload').filter((t) => t.attrs.as === 'script')]) {
    if (l.attrs.href) consider(l.attrs.href, ctx.page.url);
  }
  const files = [];
  while (queue.length && files.length < ctx.opts.maxJs) {
    const batch = queue.splice(0, Math.min(6, ctx.opts.maxJs - files.length));
    const res = await pool(batch, 6, (u) => client.request(u, { maxBytes: 5_000_000 }));
    for (const r of res) {
      if (r.status !== 200 || !r.text) continue;
      if (/html/i.test(r.headers['content-type'] || '') && /^\s*</.test(r.text)) continue; // a catch-all HTML page, not JS
      files.push(r);
      ctx.found.jsBytes += r.size || r.buf.length;
      discover(r.text, r.url);
    }
  }
  const sources = [{ label: 'the HTML page', text: ctx.page.text }, ...files.map((f) => ({ label: shortPath(f.url), text: f.text }))];
  for (const s of sources) noteBackends(s.text, ctx.found);
  ctx.found.js = files;
  return { files, sources, thirdParty, skipped: queue.length };
}

export async function run(ctx, add) {
  const { files, sources, thirdParty, skipped } = await collect(ctx);
  const scanned = [...sources];

  // Source maps
  const candidates = new Set();
  files.forEach((f, i) => {
    const m = f.text.slice(-600).match(/\/\/[#@]\s*sourceMappingURL=([^\s'"]+)\s*$/);
    const header = f.headers.sourcemap || f.headers['x-sourcemap'];
    if (header) candidates.add(resolveUrl(header, f.url));
    else if (m && !m[1].startsWith('data:')) candidates.add(resolveUrl(m[1], f.url));
    else if (i < 3) candidates.add(`${f.url.split('?')[0]}.map`);
  });
  const maps = [];
  const mapRes = await pool([...candidates].filter(Boolean), 4, (u) => ctx.client.request(u, { maxBytes: 15_000_000 }));
  for (const r of mapRes) {
    if (r.status !== 200 || !/^\s*\{/.test(r.text) || !/"mappings"\s*:/.test(r.text)) continue;
    let count = 0;
    let content = r.text;
    try {
      const j = JSON.parse(r.text);
      count = (j.sources || []).length;
      content = (j.sourcesContent || []).filter(Boolean).join('\n');
    } catch {
      /* truncated: scan the raw text */
    }
    maps.push({ url: r.url, count });
    scanned.push({ label: `source map ${shortPath(r.url)}`, text: content });
    noteBackends(content, ctx.found);
  }

  // Secrets
  const hits = new Map();
  for (const s of scanned) {
    for (const f of findSecrets(s.text)) {
      const key = `${f.rule.id}:${f.value}`;
      if (!hits.has(key)) hits.set(key, { ...f, where: new Set() });
      hits.get(key).where.add(s.label);
    }
  }
  const byRule = new Map();
  // Database addresses with a password are reported once, by the "Open database" check (API group).
  const dbElsewhere = !ctx.opts.only || ctx.opts.only.includes('api');
  const dbUrls = (ctx.found.dbUrls ||= new Map());
  for (const h of hits.values()) {
    if (h.rule.id === 'database-url' && dbElsewhere) {
      if (!dbUrls.has(h.value)) dbUrls.set(h.value, new Set());
      for (const w of h.where) dbUrls.get(h.value).add(w);
      continue;
    }
    if (!byRule.has(h.rule.id)) byRule.set(h.rule.id, []);
    byRule.get(h.rule.id).push(h);
  }
  for (const list of byRule.values()) {
    const { rule } = list[0];
    const where = [...new Set(list.flatMap((h) => [...h.where]))];
    add({
      id: `code.secret.${rule.id}`,
      title: `${rule.name} in public code`,
      level: rule.level,
      status: 'fail',
      summary: `${plural(list.length, 'key')} found in ${where.slice(0, 2).join(', ')}${where.length > 2 ? ` and ${where.length - 2} more` : ''}`,
      evidence: list.slice(0, 5).map((h) => `${mask(h.value)}${h.note ? ` (${h.note})` : ''} in ${[...h.where].slice(0, 3).join(', ')}`),
      why: 'Anyone can open your JavaScript in the browser and copy this key.',
      fix: rule.fix,
      learn: rule.learn || LEARN_SECRETS,
    });
  }
  const bytes = ctx.found.jsBytes;
  if (!byRule.size) {
    add({
      id: 'code.secrets',
      title: 'Secret keys in public code',
      level: 'critical',
      status: 'pass',
      summary: `Checked the HTML and ${plural(files.length, 'JavaScript file')} (${formatBytes(bytes)})${maps.length ? ` plus ${plural(maps.length, 'source map')}` : ''}`,
      evidence: [
        ...(dbUrls.size ? ['A database address with a password was found: see "Open database" in API endpoints'] : []),
        ...(thirdParty ? [`${plural(thirdParty, 'script')} from other companies were not checked`] : []),
        ...(skipped ? [`${plural(skipped, 'more file')} not checked (limit ${ctx.opts.maxJs}: raise it with --max-js)`] : []),
      ],
    });
  }

  // Secret-looking settings
  const envNames = new Set();
  const assigned = [];
  for (const s of scanned) {
    for (const m of s.text.matchAll(SECRET_ENV_RE)) envNames.add(m[1]);
    for (const m of s.text.matchAll(SECRET_ASSIGN_RE)) assigned.push(`${around(s.text, m.index, m[0].length, 0).replace(m[1], mask(m[1]))} in ${s.label}`);
  }
  add({
    id: 'code.env',
    title: 'Secret-named settings',
    level: 'high',
    status: envNames.size || assigned.length ? 'fail' : 'pass',
    summary:
      envNames.size || assigned.length
        ? 'Settings with secret-sounding names are in the public code'
        : 'No settings named like secrets were found',
    evidence: [...[...envNames].slice(0, 6), ...assigned.slice(0, 4)],
    why: 'Variables that start with VITE_, NEXT_PUBLIC_ or REACT_APP_ are copied into the JavaScript that every visitor downloads.',
    fix: 'Keep secrets in server-only variables (no VITE_ / NEXT_PUBLIC_ / REACT_APP_ prefix) and use them only in server code. Rotate any value that was public.',
    learn: LEARN_SECRETS,
  });

  // Public keys (normal, but rules must be right)
  const sb = ctx.found.supabase;
  const fb = ctx.found.firebase;
  const publicNotes = [];
  for (const u of sb.urls) publicNotes.push(`Supabase project ${u.replace('https://', '')}`);
  for (const [k, v] of sb.keys) publicNotes.push(`Supabase ${v.kind} key ${mask(k)}`);
  for (const d of fb.dbs) publicNotes.push(`Firebase database ${d.replace('https://', '')}`);
  for (const b of fb.buckets) publicNotes.push(`Firebase storage ${b}`);
  if (publicNotes.length) {
    add({
      id: 'code.public-keys',
      title: 'Public database keys',
      status: 'info',
      summary: ctx.opts.deep
        ? 'Public keys are normal. The "Database rules" section below tests whether your rules protect the data.'
        : 'Public keys are normal, but your database rules must block strangers. Run again with --deep to test them.',
      evidence: publicNotes.slice(0, 8),
      learn: LEARN_SUPABASE,
    });
  }

  // Source maps result
  add({
    id: 'code.sourcemaps',
    title: 'Source maps',
    level: 'medium',
    status: maps.length ? 'fail' : 'pass',
    summary: maps.length
      ? `${plural(maps.length, 'source map')} can be downloaded, with your original source code`
      : 'No source maps can be downloaded',
    evidence: maps.slice(0, 5).map((m) => `${shortPath(m.url)}${m.count ? ` (${plural(m.count, 'source file')})` : ''}`),
    why: 'Source maps give anyone your original code, comments and file names. That makes bugs much easier to find.',
    fix: 'Turn them off for production (Vite: build.sourcemap = false, Next.js: productionBrowserSourceMaps = false), or upload them to your error tracker and delete them from the server.',
  });

  // Production build
  const all = sources.map((s) => s.text).join('\n');
  let dev = null;
  if (/\/@vite\/client/.test(ctx.page.text)) dev = 'The Vite development server is running (/@vite/client)';
  else if (/\/_next\/static\/development\/|"buildId"\s*:\s*"development"/.test(ctx.page.text)) dev = 'Next.js is running in development mode';
  else if (/react-dom\.development\.js|Download the React DevTools for a better development experience/.test(all)) dev = 'The React development build is in use';
  else if (/webpack-dev-server|\[HMR\] Waiting for update signal/.test(all)) dev = 'The webpack development server is running';
  add({
    id: 'code.production',
    title: 'Production build',
    level: 'high',
    status: dev ? 'fail' : 'pass',
    summary: dev || 'No development-mode code was found',
    why: 'Development builds are slow, show extra error details and sometimes expose internal files.',
    fix: 'Deploy the output of your build command (npm run build), not the dev server (npm run dev).',
  });

  // Old libraries, and known vulnerabilities from osv.dev
  const scriptTags = ctx.doc.scripts.filter((sc) => sc.attrs.src);
  const libSources = [{ label: 'script tags', text: scriptTags.map((sc) => sc.attrs.src).join('\n') }, ...sources];
  const libs = findLibraries(libSources);
  const oldLibs = libs.filter((l) => l.lib.old(l.version));
  const assetUrls = [
    ...scriptTags.map((sc) => sc.attrs.src),
    ...ctx.doc.tags.filter((t) => t.name === 'link' && t.attrs.href).map((t) => t.attrs.href),
  ];
  // retire.js patterns: version banners, code, script addresses and file hashes.
  // A match found only in the code (no banner, address or hash) is "probable".
  const retire = [];
  for (const f of [...files.map((x) => ({ url: x.url, text: x.text })), ...scriptTags.map((sc) => ({ url: resolveUrl(sc.attrs.src, ctx.page.url) || '' }))]) {
    for (const hit of detectLibraries(f)) {
      const same = retire.find((r) => r.name === hit.name && r.version === hit.version);
      if (!same) retire.push({ ...hit, where: shortPath(f.url) });
      else if (same.probable && !hit.probable) Object.assign(same, { probable: false, how: hit.how });
    }
  }
  const pkgs = [];
  for (const p of [
    ...libs.map((l) => ({ name: NPM_NAME[l.lib.name], version: l.version, where: l.where, display: `${l.lib.name} ${l.version}` })),
    ...packagesFromUrls(assetUrls),
    ...retire.map((r) => ({ name: r.npm, version: r.version, where: r.where, display: `${r.name} ${r.version}`, probable: r.probable })),
  ]) {
    if (!p.name) continue;
    const same = pkgs.find((q) => q.name === p.name && q.version === p.version);
    if (!same) pkgs.push(p);
    else if (same.probable && !p.probable) same.probable = false;
  }
  // Libraries that get no security fixes any more (retire.js CWE-1104 notes): "end of life", not a CVE.
  const eol = [];
  for (const r of retire) {
    const note = endOfLife(r.name, r.version);
    if (note && !eol.some((e) => e.npm === r.npm && e.version === r.version)) eol.push({ ...r, note });
  }
  const osv = ctx.opts.offline || !pkgs.length ? null : await osvLookup(ctx.client, pkgs, ctx.opts.osvBase);
  const vulnerable = osv?.ok ? osv.results.filter((x) => x.vulns.length) : [];
  const order = ['low', 'medium', 'high', 'critical'];
  let libLevel = oldLibs.some((l) => l.lib.level === 'medium') ? 'medium' : oldLibs.length ? 'low' : 'medium';
  for (const v of vulnerable) for (const x of v.vulns) {
    let lv = SEVERITY_LEVEL[x.severity] || 'medium';
    if (v.pkg.probable && lv === 'high') lv = 'medium'; // a probable match alone does not block a launch
    if (order.indexOf(lv) > order.indexOf(libLevel)) libLevel = lv;
  }
  const key = (name, version) => `${name}@${version}`;
  const flagged = new Set([
    ...oldLibs.map((l) => key(NPM_NAME[l.lib.name], l.version)),
    ...vulnerable.map((v) => key(v.pkg.name, v.pkg.version)),
    ...eol.map((e) => key(e.npm || e.name, e.version)),
  ]);
  const evidence = [];
  const probableNote = ' (probable: matched in the code, no version banner)';
  for (const v of vulnerable) {
    const ids = [...new Set(v.vulns.map((x) => x.cve))];
    const fix = v.vulns.map((x) => x.fixed).filter(Boolean).sort((a, b) => (a < b ? 1 : -1))[0];
    evidence.push(`${v.pkg.display}: ${ids.slice(0, 4).join(', ')}${ids.length > 4 ? ` +${ids.length - 4} more` : ''}${fix ? ` (fixed in ${fix})` : ''}${v.pkg.probable ? probableNote : ''}`);
  }
  for (const l of oldLibs) {
    if (!vulnerable.some((v) => v.pkg.name === NPM_NAME[l.lib.name] && v.pkg.version === l.version)) evidence.push(`${l.lib.name} ${l.version}: ${l.lib.why}`);
  }
  for (const e of eol) {
    if (oldLibs.some((l) => NPM_NAME[l.lib.name] === e.npm && l.version === e.version)) continue;
    evidence.push(`${e.name} ${e.version}: end of life, no more security fixes (${e.note})${e.probable ? probableNote : ''}`);
  }
  const checkedNote = osv?.ok ? ` (checked ${plural(pkgs.length, 'library', 'libraries')} against the OSV database)` : osv && !osv.ok ? ` (osv.dev could not be reached: ${osv.error})` : '';
  add({
    id: 'code.libraries',
    title: 'Outdated JavaScript libraries',
    level: libLevel,
    status: flagged.size ? 'fail' : 'pass',
    summary: flagged.size
      ? `${plural(flagged.size, 'library', 'libraries')} with known security bugs${checkedNote}`
      : pkgs.length
        ? `Found ${pkgs.map((p) => p.display).slice(0, 5).join(', ')}: no known problems${checkedNote}`
        : `None of the ${Math.max(LIBRARIES.length, retireLibraries().length)} libraries we recognise (jQuery, Vue, React, DOMPurify, axios…) is an old version`,
    evidence: evidence.slice(0, 8),
    why: 'Old libraries with public bugs (CVEs) are easy wins for attackers, and every security audit flags them.',
    fix: 'Update the library to the fixed version (or remove it if nothing uses it). On WordPress, updating core, themes and plugins usually updates these too.',
    learn: 'https://osv.dev',
  });

  // Third-party scripts
  const issues = [];
  let tpLevel = 'low';
  let hijacked = null;
  for (const sc of scriptTags) {
    let u;
    try {
      u = new URL(sc.attrs.src, ctx.page.url);
    } catch {
      continue;
    }
    if (HIJACKED_CDN.test(u.hostname)) {
      hijacked ||= u.hostname;
      issues.push(`${u.hostname}: this CDN was taken over (polyfill.io group, 2024) and served malware to visitors`);
      tpLevel = 'critical';
    } else if (u.hostname === 'cdn.tailwindcss.com') {
      issues.push('cdn.tailwindcss.com: the Tailwind "Play CDN" is for testing only (slow, builds CSS in the browser)');
    } else if (STATIC_CDN.test(u.hostname) && !sc.attrs.integrity) {
      issues.push(`${u.hostname}${u.pathname}: loaded without an integrity="sha384-…" check`);
    }
  }
  add({
    id: 'code.third-party',
    title: 'Third-party scripts',
    level: tpLevel,
    status: issues.length ? 'fail' : 'pass',
    summary: issues.length
      ? tpLevel === 'critical'
        ? `The page loads a script from ${hijacked}, a domain known to serve malware`
        : `${plural(issues.length, 'script')} from other sites ${issues.length === 1 ? 'needs' : 'need'} attention`
      : 'Scripts from public CDNs use integrity checks (or there are none)',
    evidence: issues.slice(0, 6),
    why: 'If a CDN is hacked, every site that loads from it runs the attacker\'s code. An integrity check makes the browser refuse a changed file.',
    fix: tpLevel === 'critical'
      ? 'Remove these scripts now. Host the files yourself, or load them from cdnjs or jsDelivr with an integrity check. Modern browsers do not need polyfill.io; if you do, use Cloudflare\'s or Fastly\'s copy.'
      : 'Add integrity="sha384-…" and crossorigin="anonymous" to scripts from public CDNs (cdnjs and jsDelivr show the value), or host the file yourself.',
  });

  // Test addresses left in the code
  if (!ctx.local) {
    const devUrls = new Map();
    for (const s of sources) {
      for (const m of s.text.matchAll(DEV_URL_RE)) if (!devUrls.has(m[0])) devUrls.set(m[0], s.label);
    }
    add({
      id: 'code.dev-urls',
      title: 'Test addresses (localhost)',
      level: 'medium',
      status: devUrls.size ? 'fail' : 'pass',
      summary: devUrls.size ? `${plural(devUrls.size, 'test address', 'test addresses')} (localhost or ngrok) left in the code` : 'No localhost or ngrok addresses found',
      evidence: [...devUrls].slice(0, 6).map(([u, where]) => `${u} in ${where}`),
      why: 'A feature that calls localhost works on your computer and fails for every visitor.',
      fix: 'Use an environment variable for API addresses and set the live address in your hosting panel.',
    });
  }
}
