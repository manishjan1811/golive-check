// API endpoints: find the ones the site itself uses, then look next door (/api/config
// was found, so try /api/secrets, /api/env…). Only GET requests, never to endpoints whose
// name suggests they change something.
import { findSecrets, collect, SECRET_RULES } from './code.js';
import { UNSAFE } from '../crawl.js';
import { isLocalHost, mask, plural, pool } from '../util.js';
import { runBrowser } from './browser.js';

export const group = { id: 'api', name: 'API endpoints' };

// Names an API often uses for settings and debug data. These are only tried next to an API the site already uses.
export const NEIGHBOURS = ['config', 'configuration', 'settings', 'env', 'environment', 'secrets', 'keys', 'credentials', 'debug', 'info', 'version', 'status', 'metrics', 'admin'];
const ROOT_FILES = ['/config.json', '/env.json', '/settings.json', '/app-config.json', '/metrics'];
const MCP_PATHS = ['/mcp', '/api/mcp'];
// Never call these, even with GET: some apps change data or run commands on GET.
export const RISKY_API = /spawn|exec|run|cmd|command|shell|eval|purge|drop|kill|restart|shutdown|send|mail|pay|charge|checkout|order|subscribe|register|signup|sign-up|login|logout|reset|refresh|delete|remove|destroy|cancel|upload|import|sync|webhook|callback|goto|redirect|proxy|fetch|file|render/i;
const SECRET_KEY = /secret|passw(or)?d|pwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|token|credential|connection[_-]?string|dsn|webhook/i;
const PLACEHOLDER = /^(changeme|xxx+|your[_-]|<|\$\{|\*+$|example|test|dummy|null|undefined|true|false)/i;
const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;

const API_PATH = /["'`](\/(?:api|v\d+|rest)\/[\w\-./]+)["'`?]/g;

/** Values in a JSON document that sit under secret-sounding keys. Returns [{ key, value }]. */
export function secretLikeValues(json, out = [], path = '') {
  if (Array.isArray(json)) json.slice(0, 50).forEach((v, i) => secretLikeValues(v, out, `${path}[${i}]`));
  else if (json && typeof json === 'object') {
    for (const [k, v] of Object.entries(json)) {
      const p = path ? `${path}.${k}` : k;
      if (typeof v === 'string' && SECRET_KEY.test(k) && v.length >= 16 && !PLACEHOLDER.test(v) && !/\s/.test(v)) out.push({ key: p, value: v });
      else if (typeof v === 'object') secretLikeValues(v, out, p);
    }
  }
  return out;
}

// ---------- Password hashes ----------
// Standard hash formats (bcrypt, sha512crypt / sha256crypt / md5crypt, Argon2). Idea from
// OWASP ZAP's Hash Disclosure rule; the patterns follow the formats' own definitions.
export const HASH_RULES = [
  ['bcrypt', /\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}/g],
  ['SHA-512 crypt', /\$6\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}/g],
  ['SHA-256 crypt', /\$5\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}/g],
  ['MD5 crypt', /\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}/g],
  ['Argon2', /\$argon2(?:id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]{8,}\$[A-Za-z0-9+/]{16,}/g],
];

/** Password hashes in a text. Returns [{ kind, value }]. */
export function findHashes(text) {
  const t = String(text || '').replace(/\\\//g, '/'); // JSON may write / as \/
  const out = [];
  for (const [kind, re] of HASH_RULES) for (const m of t.matchAll(re)) if (!out.some((o) => o.value === m[0])) out.push({ kind, value: m[0] });
  return out;
}

// ---------- Open database ----------
const DB_PASS_KEY = /^(password|passwd|pwd|pass|db_password|dbpassword)$/i;
const DB_HOST_KEY = /^(host|hostname|server|address|db_host|dbhost)$/i;
const DB_HINT_KEY = /^(database|db|dbname|db_name|dialect|type|client|driver|adapter|port|user|username|uid|db_user)$/i;
const DB_FAKE_PASS = /^(password|passw0rd|secret|pass|changeme|root_password|x+|\*+|<.*>|\$\{.*\}|%.*%|\{\{.*\}\}|process\.env\..*)$/i;

/** Database settings ({ host, user, password, database }) inside a JSON document. */
export function dbConfigs(json, out = [], path = '') {
  if (Array.isArray(json)) json.slice(0, 50).forEach((v, i) => dbConfigs(v, out, `${path}[${i}]`));
  else if (json && typeof json === 'object') {
    const entries = Object.entries(json);
    const get = (re) => entries.find(([k, v]) => re.test(k) && (typeof v === 'string' || typeof v === 'number'));
    const pass = get(DB_PASS_KEY);
    const host = get(DB_HOST_KEY);
    const pw = pass && String(pass[1]);
    if (pw && host && entries.some(([k]) => DB_HINT_KEY.test(k)) && pw.length >= 3 && !/\s/.test(pw) && !PLACEHOLDER.test(pw) && !DB_FAKE_PASS.test(pw)) {
      const pick = (re) => (get(re) || [])[1];
      out.push({
        path: path || 'top level',
        host: String(host[1]),
        user: pick(/^(user|username|uid|db_user)$/i),
        database: pick(/^(database|db|dbname|db_name)$/i),
        kind: pick(/^(dialect|type|client|driver|adapter)$/i),
        password: pw,
      });
    }
    for (const [k, v] of entries) if (v && typeof v === 'object') dbConfigs(v, out, path ? `${path}.${k}` : k);
  }
  return out;
}

/** A database host that is not on the public internet (a Docker or private network name). */
export function internalDbHost(host) {
  const h = String(host).toLowerCase().replace(/^\[|\]$/g, '').replace(/:\d+$/, '');
  return !h.includes('.') || isLocalHost(h) || /\.(internal|local|lan|svc|cluster\.local|docker|localdomain|intranet|corp)$/.test(h) || /^169\.254\./.test(h);
}

/** postgres://user:pass@host:5432/db → postgres://user:****@host:5432/db (the password never shows). */
export function describeDbUrl(url) {
  const m = String(url).match(/^([a-z][\w+.-]*):\/\/([^:@/\s]+):[^@\s]+@([^/?#\s]+)(\/[^?#\s]*)?/i);
  if (!m) return { shown: mask(url), host: '' };
  const host = m[3].split(',')[0].replace(/:\d+$/, '');
  return { shown: `${m[1]}://${m[2]}:****@${m[3]}${m[4] || ''}`, host };
}

export async function run(ctx, add) {
  const { client, origin } = ctx;
  const { files, sources } = await collect(ctx);

  // 1. Endpoints the site itself uses
  const found = new Map(); // path -> how we found it
  const note = (p, how) => {
    if (!p || found.has(p) || p.includes('${') || /\/:[a-z]/i.test(p) || p.length > 120) return;
    found.set(p, how);
  };
  for (const text of [ctx.page.text, ...files.map((f) => f.text)]) {
    for (const m of text.matchAll(API_PATH)) note(m[1].replace(/\/+$/, ''), 'in the code');
  }
  if (ctx.opts.browser) {
    const br = await runBrowser(ctx);
    for (const u of br.apiCalls || []) {
      try {
        const x = new URL(u);
        if (x.origin === origin) note(x.pathname.replace(/\/+$/, ''), 'called by the page');
      } catch {
        /* skip */
      }
    }
  }
  const used = [...found.keys()].filter((p) => !RISKY_API.test(p) && !UNSAFE.test(p)).slice(0, 20);
  const skipped = [...found.keys()].length - used.length;

  // 2. Next-door names under each API folder the site uses
  const bases = new Set(used.map((p) => p.replace(/\/[^/]*$/, '/')).filter((b) => b.length > 1 && b.split('/').length <= 4));
  const neighbours = [];
  for (const b of [...bases].slice(0, 3)) for (const n of NEIGHBOURS) neighbours.push(b + n);
  const targets = [...new Set([...used, ...neighbours, ...ROOT_FILES])];

  const res = await pool(targets, 4, (p) => client.request(origin + p, { maxBytes: 500_000, headers: { accept: 'application/json, text/plain;q=0.9, */*;q=0.5' } }));
  const answers = [];
  targets.forEach((p, i) => {
    const r = res[i];
    if (r.status !== 200 || !r.text) return;
    const type = r.headers['content-type'] || '';
    const isJson = /json/i.test(type) || /^\s*[[{]/.test(r.text.slice(0, 50));
    const isMetrics = /^# (HELP|TYPE) \w+/m.test(r.text) && /text\/plain/i.test(type);
    if (!isJson && !isMetrics) return; // an HTML page (often the app's own catch-all), not an API answer
    answers.push({ path: p, r, isJson, isMetrics, how: found.get(p) || (neighbours.includes(p) ? 'next to an API the site uses' : 'common name') });
  });

  // 3. Secrets in API answers
  // A file the code check already read (e.g. <script src="/api/config">) has its keys reported there.
  // Database addresses and passwords go to the "Open database" result below instead.
  const readByCode = new Set(files.map((f) => { try { return new URL(f.url).pathname; } catch { return ''; } }));
  const leaks = [];
  const dbUrls = new Map(); // address -> where
  const noteDb = (value, where) => {
    if (!dbUrls.has(value)) dbUrls.set(value, new Set());
    dbUrls.get(value).add(where);
  };
  const dbSettings = [];
  for (const a of answers) {
    const secrets = findSecrets(a.r.text).filter((h) => h.rule.level !== 'low');
    for (const h of secrets) if (h.rule.id === 'database-url') noteDb(h.value, a.path);
    const allHits = secrets.filter((h) => h.rule.id !== 'database-url');
    const hits = readByCode.has(a.path) ? [] : allHits;
    let json = null;
    if (a.isJson) {
      try {
        json = JSON.parse(a.r.text);
      } catch {
        /* not valid JSON */
      }
    }
    const configs = json ? dbConfigs(json) : [];
    for (const c of configs) dbSettings.push({ ...c, where: a.path });
    const named = json
      ? secretLikeValues(json).filter((x) => !secrets.some((h) => h.value === x.value || h.value.includes(x.value)) && !configs.some((c) => c.password === x.value))
      : [];
    if (hits.length || named.length) leaks.push({ a, hits, named });
  }
  const order = ['low', 'medium', 'high', 'critical'];
  let leakLevel = 'medium';
  for (const l of leaks) for (const h of l.hits) if (order.indexOf(h.rule.level) > order.indexOf(leakLevel)) leakLevel = h.rule.level;
  if (leaks.some((l) => /secret|key|credential|config|env/i.test(l.a.path)) && leakLevel === 'medium') leakLevel = 'high';
  add({
    id: 'api.secrets',
    title: 'No secrets in public API answers',
    level: leaks.length ? leakLevel : 'critical',
    // With no API answers at all there was nothing to check, so no points either way.
    status: leaks.length ? 'fail' : answers.length ? 'pass' : 'skip',
    summary: leaks.length
      ? `${plural(leaks.length, 'API endpoint')} hand out secrets to anyone: ${leaks.map((l) => l.a.path).slice(0, 3).join(', ')}`
      : answers.length
        ? `Checked ${plural(answers.length, 'API answer')}: no secrets`
        : `No public JSON API answers found (tried ${plural(targets.length, 'path')})`,
    evidence: leaks
      .flatMap((l) => [
        ...l.hits.map((h) => `${l.a.path}: ${h.rule.name} ${mask(h.value)}`),
        ...l.named.slice(0, 4).map((x) => `${l.a.path}: "${x.key}" looks like a secret (${mask(x.value)})`),
      ])
      .slice(0, 10),
    why: 'Anyone can call these addresses and copy the keys and passwords. API endpoints are found easily from the site\'s JavaScript or by guessing common names.',
    fix: 'Remove secrets from API answers (keep them in server-side settings), rotate every key and password that was exposed, and put debug or config endpoints behind a login or turn them off in production.',
    learn: 'https://manishjan1811.github.io/vapt-notes/pages/cicd/exposed-secrets.html',
  });

  // 3b. Open database: address and password readable by anyone
  // The code check already looked in the page, the JavaScript and source maps; without it, look here.
  const codeRan = !ctx.opts.only || ctx.opts.only.includes('code');
  if (!codeRan) {
    const dbRule = SECRET_RULES.find((r) => r.id === 'database-url');
    for (const s of sources) for (const m of s.text.matchAll(dbRule.re)) noteDb(m[1], s.label);
  }
  for (const [value, where] of ctx.found.dbUrls || []) for (const w of where) noteDb(value, w);
  const dbLines = [];
  let dbPublicHost = false;
  for (const [value, where] of dbUrls) {
    const d = describeDbUrl(value);
    const internal = d.host && internalDbHost(d.host);
    if (!internal) dbPublicHost = true;
    dbLines.push(`${d.shown} in ${[...where].slice(0, 3).join(', ')}${internal ? ` (host "${d.host}" is an internal name)` : ''}`);
  }
  for (const c of dbSettings) {
    const internal = internalDbHost(c.host);
    if (!internal) dbPublicHost = true;
    const what = [c.kind, 'database', c.database ? `"${c.database}"` : ''].filter(Boolean).join(' ');
    dbLines.push(`${c.where} → ${c.path}: ${what} on ${c.host}${c.user ? `, user ${c.user}` : ''}, password ****`);
  }
  const checkedPlaces = `the page, ${plural(files.length, 'JavaScript file')} and ${plural(answers.length, 'API answer')}`;
  add({
    id: 'api.database',
    title: 'Open database',
    level: dbLines.length && !dbPublicHost ? 'high' : 'critical',
    status: dbLines.length ? 'fail' : 'pass',
    summary: dbLines.length
      ? `Anyone can read the address and password of your database${dbPublicHost ? '' : ' (the host is an internal name, so it may not be reachable from the internet, but the password is out)'}`
      : `No database address or password in ${checkedPlaces}`,
    evidence: dbLines.slice(0, 6),
    why: 'With the address and password, anyone who can reach the database can read, change or delete all of its data. An internal address is still a leak: the same password is often reused, and one SSRF bug is enough to reach it.',
    fix: 'Remove database settings from everything the browser can load (config endpoints, JavaScript, JSON files). Change the database password now, keep it only in server-side environment variables, and allow database connections only from your app servers.',
    learn: 'https://manishjan1811.github.io/vapt-notes/pages/cicd/exposed-secrets.html',
  });

  // 4. Personal data in API answers
  const people = answers
    .filter((a) => a.isJson)
    .map((a) => ({ a, emails: new Set((a.r.text.match(EMAIL) || []).map((x) => x.toLowerCase()).filter((x) => !/example\.|noreply|no-reply|support@|info@|hello@|contact@/.test(x))) }))
    .filter((x) => x.emails.size >= 3);
  add({
    id: 'api.personal-data',
    title: 'No personal data in public API answers',
    level: 'high',
    status: people.length ? 'fail' : answers.some((a) => a.isJson) ? 'pass' : 'skip',
    summary: people.length
      ? `${plural(people.length, 'API endpoint')} ${people.length === 1 ? 'returns' : 'return'} email addresses of people to anyone, without a login`
      : answers.some((a) => a.isJson)
        ? 'No lists of people\'s email addresses in public API answers'
        : 'No public JSON API answers to check',
    evidence: people.map((x) => `${x.a.path}: ${plural(x.emails.size, 'email address', 'email addresses')}`),
    why: 'Customer or user lists that anyone can download are a data leak, and under India\'s DPDP Act a reportable one.',
    fix: 'Require a login for these endpoints and return only the logged-in user\'s own data.',
  });

  // 5. Metrics
  const metrics = answers.filter((a) => a.isMetrics);
  if (metrics.length) {
    add({
      id: 'api.metrics',
      title: 'Monitoring metrics are private',
      level: 'medium',
      status: 'fail',
      summary: `Server metrics are public at ${metrics.map((m) => m.path).join(', ')}`,
      why: 'Metrics show internal names, versions, traffic and errors, which helps attackers plan.',
      fix: 'Serve /metrics only on an internal port, or protect it with a login or an IP allow-list.',
    });
  }

  // 6. Open MCP server (AI agent tools)
  const mcpTargets = [...new Set([...MCP_PATHS, ...[...bases].map((b) => `${b}mcp`)])].slice(0, 4);
  const mcp = await pool(mcpTargets, 2, (p) =>
    client.request(origin + p, {
      method: 'POST',
      cache: false,
      maxBytes: 20000,
      headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'golive-check', version: '1' } } }),
    }),
  );
  const openMcp = mcpTargets.filter((p, i) => mcp[i].status === 200 && /"serverInfo"|"protocolVersion"/.test(mcp[i].text));
  add({
    id: 'api.mcp',
    title: 'AI agent (MCP) server is not open',
    level: 'high',
    status: openMcp.length ? 'fail' : 'pass',
    summary: openMcp.length ? `An MCP server answers anyone at ${openMcp.join(', ')}: AI agents, and attackers, can list and call its tools` : 'No open MCP server found',
    why: 'An MCP server gives AI agents tools (read files, query the database, send email). Open to the internet, anyone can use those tools.',
    fix: 'Put the MCP server behind authentication (OAuth), and give its tools the least access they need.',
    learn: 'https://manishjan1811.github.io/vapt-notes/pages/ai/mcp-agent-security.html',
  });

  // 7. CORS on API answers
  const corsTargets = answers.filter((a) => a.isJson).slice(0, 3);
  const evil = 'https://golive-check.invalid';
  const cors = await pool(corsTargets, 3, (a) => client.request(origin + a.path, { cache: false, maxBytes: 2000, headers: { origin: evil, accept: 'application/json' } }));
  const loose = corsTargets
    .map((a, i) => ({ a, acao: cors[i].headers['access-control-allow-origin'], creds: (cors[i].headers['access-control-allow-credentials'] || '').toLowerCase() === 'true' }))
    .filter((x) => (x.acao === evil || x.acao === 'null') && x.creds);
  if (corsTargets.length) {
    add({
      id: 'api.cors',
      title: 'API CORS rules',
      level: 'high',
      status: loose.length ? 'fail' : 'pass',
      summary: loose.length ? `${plural(loose.length, 'API endpoint')} ${loose.length === 1 ? 'lets' : 'let'} any website read answers with the visitor's login` : `Checked ${plural(corsTargets.length, 'API endpoint')}: other websites cannot read them with the visitor's login`,
      evidence: loose.map((x) => `${x.a.path}: Access-Control-Allow-Origin copies the Origin, with credentials`),
      why: 'A malicious page could read your logged-in visitors\' data from these endpoints.',
      fix: 'Allow only your own domains in Access-Control-Allow-Origin, and never copy the Origin header back with credentials.',
    });
  }

  // 8. What was found
  if (found.size || answers.length) {
    add({
      id: 'api.found',
      title: 'API endpoints found',
      status: 'info',
      summary: `${plural(found.size, 'endpoint')} found in the site (${plural(answers.length, 'public JSON answer')})${skipped ? `; ${skipped} not called because ${skipped === 1 ? 'its name suggests it changes' : 'their names suggest they change'} data` : ''}`,
      evidence: answers.slice(0, 8).map((a) => `${a.path} (${a.how})`),
    });
  }
}

/** Password hashes in any JSON or error answer the checks got. */
export async function finish(ctx, add) {
  const seen = ctx.seen || { json: [], errors: [] };
  const leaked = new Set(ctx.found.leaked || []);
  const hits = [];
  const done = new Set();
  for (const r of [...(seen.json || []), ...(seen.errors || [])]) {
    if (done.has(r.url) || leaked.has(r.url) || /javascript|css/i.test(r.type || '')) continue;
    done.add(r.url);
    try {
      if (new URL(r.url).hostname !== ctx.host) continue;
    } catch {
      continue;
    }
    const found = findHashes(r.text);
    if (found.length) hits.push({ url: r.url, status: r.status, found });
  }
  if (!hits.length) return;
  const count = hits.reduce((n, h) => n + h.found.length, 0);
  add({
    id: 'api.password-hashes',
    title: 'Password hashes in public answers',
    level: 'high',
    status: 'fail',
    summary: `${plural(count, 'password hash', 'password hashes')} can be read without a login`,
    evidence: hits.slice(0, 5).map((h) => {
      let path = h.url;
      try {
        path = new URL(h.url).pathname;
      } catch {
        /* keep the full address */
      }
      return `${path}${h.status >= 400 ? ` (error ${h.status})` : ''}: ${h.found.slice(0, 2).map((f) => `${f.kind} ${mask(f.value)}`).join(', ')}${h.found.length > 2 ? ` and ${h.found.length - 2} more` : ''}`;
    }),
    why: 'Hashes can be cracked offline, and weak or reused passwords fall within minutes. They also show which accounts exist.',
    fix: 'Never send password hashes to the browser: remove the field from API answers and error messages. Then ask the affected users to change their passwords.',
  });
}
