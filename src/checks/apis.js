// API endpoints: find the ones the site itself uses, then look next door (/api/config
// was found, so try /api/secrets, /api/env…). Only GET requests, never to endpoints whose
// name suggests they change something.
import { findSecrets, collect } from './code.js';
import { UNSAFE } from '../crawl.js';
import { mask, plural, pool } from '../util.js';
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

export async function run(ctx, add) {
  const { client, origin } = ctx;
  const { files } = await collect(ctx);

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
  const readByCode = new Set(files.map((f) => { try { return new URL(f.url).pathname; } catch { return ''; } }));
  const leaks = [];
  for (const a of answers) {
    const allHits = findSecrets(a.r.text).filter((h) => h.rule.level !== 'low');
    const hits = readByCode.has(a.path) ? [] : allHits;
    let json = null;
    if (a.isJson) {
      try {
        json = JSON.parse(a.r.text);
      } catch {
        /* not valid JSON */
      }
    }
    const named = json ? secretLikeValues(json).filter((x) => !allHits.some((h) => h.value === x.value)) : [];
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
