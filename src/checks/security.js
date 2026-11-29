// Security headers, cookies, CORS, versions, debug pages and security.txt.
//
// The database error signatures marked "ZAP" below are adapted from OWASP ZAP's
// application_errors.xml and InsecureAuthenticationScanRule (github.com/zaproxy/zap-extensions),
// Copyright The ZAP Development Team, Apache License 2.0. See THIRD_PARTY_NOTICES.md.
// The CSP, Referrer-Policy, HSTS and cookie rules follow the logic of MDN HTTP Observatory and
// webhint (ideas only, written from scratch here).
import { meta } from '../html.js';
import { NOTES, mask, plural, shortPath } from '../util.js';
import { findSecrets } from './code.js';

export const group = { id: 'security', name: 'Security settings' };

const HEADERS_LEARN = `${NOTES}/header-analyzer.html`;
const SEE_FIX = 'Add the header. The copy-paste header fix in the HTML report has it ready for your host.';

// ---------- Content-Security-Policy ----------
// A <meta> CSP cannot use these (the browser ignores them there).
const META_IGNORED = new Set(['frame-ancestors', 'report-uri', 'sandbox']);
const DUPLICATE_OK = new Set(['report-uri', 'report-to']);
const NONCE_OR_HASH = /^'(?:nonce-|sha256-|sha384-|sha512-)/;
const ANY_SOURCE = new Set(['*', 'http:', 'https:', 'data:']);

/**
 * All policies in a CSP value. Two headers arrive joined by ", ", and each one is enforced,
 * so "a, b" is two policies. Returns [{ directives: { name: [tokens] }, duplicates: [names] }].
 */
export function parseCspPolicies(value, { meta: fromMeta = false } = {}) {
  const out = [];
  for (const part of String(value || '').split(',')) {
    const directives = {};
    const duplicates = [];
    for (const piece of part.split(';')) {
      const tokens = piece.trim().split(/\s+/).filter(Boolean);
      if (!tokens.length) continue;
      const name = tokens.shift().toLowerCase();
      if (fromMeta && META_IGNORED.has(name)) continue;
      if (name in directives) {
        if (!DUPLICATE_OK.has(name) && !duplicates.includes(name)) duplicates.push(name);
        continue;
      }
      const list = tokens.map((t) => t.toLowerCase());
      directives[name] = name.endsWith('-src') && !list.length ? ["'none'"] : list; // an empty source list means 'none'
    }
    if (Object.keys(directives).length || duplicates.length) out.push({ directives, duplicates });
  }
  return out;
}

/** The first policy's directives (kept for callers that need one policy). */
export function parseCsp(value) {
  return parseCspPolicies(value)[0]?.directives || {};
}

/** What one policy lets scripts and plugins do. null list = no rule at all = anything goes. */
export function cspRisks(policy) {
  const d = policy.directives;
  const script = d['script-src'] || d['default-src'] || null;
  const object = d['object-src'] || d['default-src'] || null;
  const nonceOrHash = !!script && script.some((t) => NONCE_OR_HASH.test(t));
  // 'strict-dynamic' with a nonce or hash: the browser ignores host sources, 'self' and 'unsafe-inline'.
  const strictDynamic = nonceOrHash && script.includes("'strict-dynamic'");
  return {
    noScriptRule: !script,
    inline: !script || (script.includes("'unsafe-inline'") && !nonceOrHash),
    anySite: !script || (!strictDynamic && script.some((t) => ANY_SOURCE.has(t))),
    objects: !object || object.some((t) => ANY_SOURCE.has(t)),
    baseUri: !d['base-uri'],
    formAction: !d['form-action'],
  };
}

/**
 * Grade all policies together: a script is allowed only if every policy allows it, so a
 * weakness counts only when every policy has it.
 */
export function gradeCsp(policies) {
  const risks = policies.map(cspRisks);
  const all = (k) => risks.length > 0 && risks.every((r) => r[k]);
  const weak = [];
  const notes = [];
  for (const p of policies) for (const name of p.duplicates) weak.push(`${name} is set twice in one policy, which makes the policy invalid`);
  if (all('noScriptRule')) weak.push('it has no script-src or default-src, so any script can run');
  else {
    if (all('inline')) weak.push("script-src allows 'unsafe-inline'");
    if (all('anySite')) weak.push('script-src allows scripts from any website');
    if (all('objects')) weak.push("object-src (or default-src) does not block plugins: use object-src 'none'");
  }
  if (all('baseUri')) notes.push("Tip: add base-uri 'self' (or 'none') so an injected <base> tag cannot redirect your scripts");
  if (all('formAction')) notes.push("Tip: add form-action 'self' so injected forms cannot post to other sites");
  return { weak, notes };
}

/** Strict-Transport-Security: max-age in seconds, and whether it was sent more than once. */
export function parseHsts(value) {
  const v = String(value || '');
  return { age: Number((v.match(/max-age\s*=\s*"?(\d+)/i) || [])[1] || 0), twice: v.includes(',') };
}

// ---------- Referrer-Policy ----------
const REFERRER_VALUES = ['no-referrer', 'no-referrer-when-downgrade', 'same-origin', 'origin', 'strict-origin', 'origin-when-cross-origin', 'strict-origin-when-cross-origin', 'unsafe-url'];
// These send the page address (or at least your domain) to other sites, even over plain http.
const REFERRER_UNSAFE = new Set(['unsafe-url', 'no-referrer-when-downgrade', 'origin', 'origin-when-cross-origin']);

/** The policy a browser uses: the last valid value in a comma list (header first, then <meta>). */
export function referrerPolicy(...values) {
  const tokens = values.filter(Boolean).join(',').split(',').map((t) => t.trim().toLowerCase());
  return tokens.filter((t) => REFERRER_VALUES.includes(t)).pop() || null;
}

export function parseCookie(line) {
  const parts = line.split(';').map((p) => p.trim());
  const [pair, ...attrs] = parts;
  const name = pair.split('=')[0].trim();
  const a = {};
  for (const x of attrs) {
    const [k, ...v] = x.split('=');
    a[k.trim().toLowerCase()] = v.join('=').trim() || true;
  }
  return { name, attrs: a };
}

const SENSITIVE_COOKIE = /sess|^sid$|auth|token|jwt|login|remember|connect\.sid/i;
// Cookies set by load balancers, CDNs and bot checks. They hold no login, so a missing flag matters less.
export const INFRA_COOKIE = /^(AWSALB|AWSALBCORS|AWSALBTG|AWSALBTGCORS|AWSELB|AWSELBCORS|__cf_bm|_cfuvid|cf_clearance|__cfruid|ARRAffinity|ARRAffinitySameSite|BIGipServer.*|TS01[0-9a-f]*|incap_ses_.*|visid_incap_.*|nlbi_.*|ak_bmsc|bm_sv|_abck|bm_sz|SERVERID|ROUTEID|X-Mapping-.*)$/;

/** A Set-Cookie that deletes the cookie (expired, or Max-Age of 0 or less). */
export function deletesCookie(c, now = Date.now()) {
  const maxAge = c.attrs['max-age'];
  if (maxAge !== undefined && maxAge !== true && Number(maxAge) <= 0) return true;
  const exp = typeof c.attrs.expires === 'string' ? Date.parse(c.attrs.expires) : NaN;
  return !Number.isNaN(exp) && exp < now;
}

/**
 * Problems with one cookie. Returns { issues: [text], serious }.
 * host: the site's host name; https: whether the page is on HTTPS.
 */
export function cookieIssues(c, { host = '', https = true } = {}) {
  const issues = [];
  let serious = false;
  const infra = INFRA_COOKIE.test(c.name);
  const a = c.attrs;
  if (https && !a.secure) {
    issues.push('no Secure');
    if (!infra) serious = true;
  }
  if (SENSITIVE_COOKIE.test(c.name) && !a.httponly) {
    issues.push('no HttpOnly');
    serious = true;
  }
  const ss = a.samesite === undefined ? null : a.samesite === true ? '' : String(a.samesite).toLowerCase();
  if (ss === null) issues.push('no SameSite');
  else if (!['lax', 'strict', 'none'].includes(ss)) issues.push(`SameSite=${a.samesite === true ? '' : a.samesite} is not a valid value (use Lax, Strict or None)`);
  else if (ss === 'none' && !a.secure) {
    issues.push('SameSite=None without Secure, so browsers reject the cookie');
    serious = true;
  }
  if (c.name.startsWith('__Host-') && (!a.secure || a.path !== '/' || a.domain)) issues.push('a __Host- cookie needs Secure, Path=/ and no Domain, so browsers reject it');
  else if (c.name.startsWith('__Secure-') && !a.secure) issues.push('a __Secure- cookie needs Secure, so browsers reject it');
  const domain = typeof a.domain === 'string' ? a.domain.replace(/^\./, '').toLowerCase() : null;
  if (domain && domain !== host.toLowerCase() && host.toLowerCase().endsWith(`.${domain}`)) issues.push(`Domain=${domain} also sends it to every other subdomain of ${domain}`);
  return { issues, serious, infra };
}

export const DEBUG_SIGNS = [
  [/Traceback \(most recent call last\)/, 'a Python error trace'],
  [/you have <code>DEBUG = True<\/code>|DEBUG = True in your Django settings/, 'the Django debug page'],
  [/Werkzeug Debugger|werkzeug\.exceptions/, 'the Flask (Werkzeug) debugger'],
  [/Whoops! There was an error|laravel\/framework\/src|Symfony\\Component\\[A-Z]/, 'the Laravel / Symfony debug page'],
  [/<b>(?:Fatal error|Warning|Parse error|Notice|Deprecated)<\/b>:[\s\S]{0,500}? on line <b>\d+/i, 'a PHP error message'],
  [/at [\w.$<>]+ \((?:\/|[A-Z]:\\)[^)\n]*node_modules[^)\n]*\)/, 'a Node.js error trace'],
  // Only the detailed ASP.NET page: the safe one ("Runtime Error", "Trace Error") starts with the same heading.
  [/Server Error in '[^'\n]*' Application[\s\S]{0,5000}?(?:Exception Details:|Stack Trace:|Source Error:)|ASP\.NET is configured to show verbose error/, 'the ASP.NET error page'],
  [/ActionController::RoutingError|Rails\.root:/, 'the Rails debug page'],
  [/Unhandled Runtime Error|webpack-internal:\/\//, 'the Next.js development error overlay'],
  // Database error messages (ZAP)
  [/You have an error in your SQL syntax|Unknown database '[^'\n]{0,80}'|Table '[^'\n]{0,80}' doesn't exist|supplied argument is not a valid MySQL result/, 'a MySQL error message'],
  [/ORA-\d{4,5}:\s/i, 'an Oracle database error message'],
  [/pg_query\(\)[:]*\squery\sfailed:\serror:\s|unterminated quoted string at or near|Warning: pg_connect\(\): Unable to connect to PostgreSQL server/i, 'a PostgreSQL error message'],
  [/Microsoft OLE DB Provider for (?:ODBC Drivers|SQL Server)|ODBC SQL Server Driver|Unclosed quotation mark before the character string/, 'a Microsoft SQL Server error message'],
  [/Exception report[\s\S]{0,3000}?message[\s\S]{0,3000}?description[\s\S]{0,3000}?exception/i, 'the Tomcat error page'],
];

// ---------- Debug headers ----------
// Headers that only debug setups send: the Symfony profiler, ChromeLogger (server logs in a
// header) and internal server names.
export const DEBUG_HEADERS = {
  'x-debug-token': ['medium', 'Symfony profiler token'],
  'x-debug-token-link': ['medium', 'link to the Symfony profiler'],
  'x-chromelogger-data': ['high', 'server logs (ChromeLogger)'],
  'x-chromephp-data': ['high', 'server logs (ChromePhp)'],
  'x-backend-server': ['low', 'internal server name'],
};

/** A short, masked description of a debug header value. */
export function describeDebugHeader(name, value) {
  if (name === 'x-chromelogger-data' || name === 'x-chromephp-data') {
    try {
      const j = JSON.parse(Buffer.from(String(value), 'base64').toString('utf8'));
      const rows = Array.isArray(j.rows) ? j.rows : [];
      let first = rows.length ? JSON.stringify(rows[0][0]).slice(0, 100) : '';
      for (const f of findSecrets(first)) first = first.split(f.value).join(mask(f.value));
      return `${plural(rows.length, 'log row')}${first ? `, first: ${first}` : ''}`;
    } catch {
      return 'present (not readable)';
    }
  }
  return String(value).slice(0, 80);
}

export async function run(ctx, add) {
  const h = ctx.page.headers;
  const missing = (name, value) => ctx.missingHeaders.push([name, value]);

  // Debug headers: on the answers we already have, and on every answer from now on.
  const debugSeen = (ctx.found.debugHeaders = new Map());
  const noteDebug = (r) => {
    if (!r?.headers) return;
    try {
      if (new URL(r.url).hostname !== ctx.host) return;
    } catch {
      return;
    }
    for (const name of Object.keys(DEBUG_HEADERS)) if (r.headers[name] && !debugSeen.has(name)) debugSeen.set(name, { url: r.url, value: r.headers[name] });
  };
  for (const r of [...ctx.chain, ctx.notFound]) noteDebug(r);
  ctx.client.watch?.(noteDebug);

  // 1. HSTS
  if (ctx.https) {
    const v = h['strict-transport-security'];
    const { age, twice } = parseHsts(v); // two headers arrive joined by ", "
    if (!v) missing('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    add({
      id: 'security.hsts',
      title: 'HSTS (always use HTTPS)',
      level: 'medium',
      status: v && !twice && age >= 15552000 ? 'pass' : 'fail',
      summary: !v
        ? 'The Strict-Transport-Security header is missing'
        : twice
          ? 'Strict-Transport-Security is sent more than once, which makes it invalid'
          : age < 15552000
            ? `max-age is only ${plural(Math.round(age / 86400), 'day')}`
            : `Strict-Transport-Security: ${v}`,
      evidence: twice ? [`Strict-Transport-Security: ${v.slice(0, 200)}`] : [],
      why: 'It tells browsers to always use HTTPS for your site, even when someone clicks an old http:// link.',
      fix: !v ? SEE_FIX : twice ? 'Send the header only once (it is often added both by the app and by the server or CDN).' : 'Raise max-age to at least 15552000 (180 days). 31536000 (1 year) is the usual value.',
      learn: HEADERS_LEARN,
    });
  }

  // 2. Content-Security-Policy
  const cspHeader = h['content-security-policy'];
  const cspMeta = meta(ctx.doc, 'content-security-policy');
  const csp = cspHeader || cspMeta;
  if (!csp) {
    missing('Content-Security-Policy-Report-Only', '');
    add({
      id: 'security.csp',
      title: 'Content-Security-Policy',
      level: 'medium',
      status: 'fail',
      summary: h['content-security-policy-report-only']
        ? 'Only a Report-Only policy is set, so nothing is blocked yet'
        : 'The Content-Security-Policy header is missing',
      why: 'A CSP is the strongest guard against XSS: it tells the browser which scripts are allowed to run.',
      fix: 'Start with the Report-Only policy in the copy-paste fix. It was built from the files your page really loads.',
      learn: HEADERS_LEARN,
    });
  } else {
    // The header and a <meta> policy are both enforced.
    const policies = [...parseCspPolicies(cspHeader), ...parseCspPolicies(cspMeta, { meta: true })];
    const { weak, notes } = gradeCsp(policies);
    const shown = [cspHeader, cspMeta].filter(Boolean).map((v) => (v.length > 220 ? `${v.slice(0, 220)}…` : v));
    add({
      id: 'security.csp',
      title: 'Content-Security-Policy',
      level: weak.length ? 'low' : 'medium',
      status: weak.length ? 'fail' : 'pass',
      summary: weak.length
        ? `A CSP is set, but ${weak.join(' and ')}`
        : `A CSP is set${cspHeader ? '' : ' (with a meta tag)'}${policies.length > 1 ? ` (${policies.length} policies, all enforced)` : ''}`,
      evidence: [...shown, ...notes],
      why: 'With these gaps, the CSP will not stop an XSS attack.',
      fix: "Remove 'unsafe-inline' and wildcards from script-src. Use nonces or hashes for the inline scripts you need.",
      learn: HEADERS_LEARN,
    });
  }

  // 3. Clickjacking
  const xfo = (h['x-frame-options'] || '').trim().toUpperCase();
  const frameAncestors = cspHeader && /frame-ancestors/i.test(cspHeader);
  const framed = xfo === 'DENY' || xfo === 'SAMEORIGIN' || frameAncestors;
  if (!framed) missing('X-Frame-Options', 'SAMEORIGIN');
  add({
    id: 'security.frames',
    title: 'Clickjacking protection',
    level: 'medium',
    status: framed ? 'pass' : 'fail',
    summary: framed
      ? frameAncestors
        ? 'CSP frame-ancestors is set'
        : `X-Frame-Options: ${xfo}`
      : 'Any website can show your page inside a frame',
    why: 'An attacker can load your site in a hidden frame and trick visitors into clicking buttons they cannot see.',
    fix: SEE_FIX,
    learn: HEADERS_LEARN,
  });

  // 4. nosniff
  const nosniff = (h['x-content-type-options'] || '').toLowerCase().includes('nosniff');
  if (!nosniff) missing('X-Content-Type-Options', 'nosniff');
  add({
    id: 'security.nosniff',
    title: 'X-Content-Type-Options',
    level: 'low',
    status: nosniff ? 'pass' : 'fail',
    summary: nosniff ? 'X-Content-Type-Options: nosniff' : 'The X-Content-Type-Options header is missing',
    why: 'Stops browsers from guessing file types, which can turn an uploaded file into a script.',
    fix: SEE_FIX,
    learn: HEADERS_LEARN,
  });

  // 5. Referrer-Policy
  const refHeader = h['referrer-policy'] || '';
  const refMeta = meta(ctx.doc, 'referrer') || '';
  const ref = referrerPolicy(refHeader, refMeta);
  const refSet = !!(refHeader || refMeta);
  if (!refHeader) missing('Referrer-Policy', 'strict-origin-when-cross-origin');
  const refUnsafe = ref && REFERRER_UNSAFE.has(ref);
  add({
    id: 'security.referrer',
    title: 'Referrer-Policy',
    level: 'low',
    // Not set is fine: browsers default to strict-origin-when-cross-origin.
    status: !refSet ? 'info' : !ref || refUnsafe ? 'fail' : 'pass',
    summary: !refSet
      ? 'Not set: browsers then use strict-origin-when-cross-origin, which is safe. Setting it makes that sure in every browser.'
      : !ref
        ? `"${(refHeader || refMeta).slice(0, 80)}" is not a valid Referrer-Policy, so browsers ignore it`
        : refUnsafe
          ? `Referrer-Policy: ${ref} sends ${ref === 'origin' || ref === 'origin-when-cross-origin' ? 'your domain' : 'full page addresses'} to other sites, even over plain http://`
          : `Referrer-Policy: ${ref}${refMeta && !refHeader ? ' (meta tag)' : ''}`,
    why: 'Page addresses can contain private data (search terms, reset tokens). This header limits what other sites see.',
    fix: refUnsafe || (refSet && !ref) ? 'Use strict-origin-when-cross-origin (or no-referrer).' : SEE_FIX,
    learn: HEADERS_LEARN,
  });

  // 6. Permissions-Policy
  const pp = h['permissions-policy'];
  if (!pp) missing('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  add({
    id: 'security.permissions',
    title: 'Permissions-Policy',
    level: 'low',
    status: pp ? 'pass' : 'info',
    summary: pp ? 'Permissions-Policy is set' : 'Not set. Optional: it turns off browser features (camera, microphone, location) you do not use.',
    why: 'Turns off browser features you do not use (camera, microphone, location), so injected code cannot use them either.',
    fix: `${SEE_FIX} If your site needs one of these features, remove it from the list.`,
    learn: HEADERS_LEARN,
  });

  // 7. Cookies
  // Cookies being deleted (expired, Max-Age=0) are left out: they will not be stored.
  const all = ctx.chain.flatMap((r) => r.cookies || []).filter((line) => !deletesCookie(parseCookie(line)));
  const problems = [];
  let serious = false;
  for (const line of all) {
    const c = parseCookie(line);
    const { issues, serious: bad, infra } = cookieIssues(c, { host: ctx.host, https: ctx.https });
    if (bad) serious = true;
    if (issues.length) problems.push(`${c.name}: ${issues.join(', ')}${infra ? ' (load balancer / CDN cookie, no login inside)' : ''}`);
  }
  add({
    id: 'security.cookies',
    title: 'Cookie settings',
    level: serious ? 'medium' : 'low',
    status: problems.length ? 'fail' : 'pass',
    summary: !all.length
      ? 'No cookies are set on the home page'
      : problems.length
        ? `${plural(problems.length, 'cookie')} without safe settings`
        : `${plural(all.length, 'cookie')}, all with safe settings`,
    evidence: problems.slice(0, 8),
    why: 'Secure keeps cookies off plain http://, HttpOnly hides login cookies from scripts (and from XSS), SameSite helps stop CSRF. A cookie with a broken setting may be rejected by the browser.',
    fix: 'Set cookies with: Secure; HttpOnly; SameSite=Lax (use SameSite=None; Secure only for cookies that must work across sites).',
    learn: `${NOTES}/pages/web/session-flaws.html`,
  });

  // 8. CORS
  const evil = 'https://golive-check.invalid';
  const probe = await ctx.client.request(ctx.page.url, { headers: { origin: evil, accept: 'text/html' }, maxBytes: 2000 });
  const acao = probe.headers['access-control-allow-origin'];
  const creds = (probe.headers['access-control-allow-credentials'] || '').toLowerCase() === 'true';
  let corsStatus = 'pass';
  let corsLevel = 'high';
  let corsSummary = acao ? `Access-Control-Allow-Origin: ${acao}` : 'Other websites cannot read your pages';
  if ((acao === evil || acao === 'null') && creds) {
    corsStatus = 'fail';
    corsSummary = 'Any website can read your pages as the logged-in visitor (the Origin is copied back, with credentials allowed)';
  } else if (acao === evil) {
    corsStatus = 'fail';
    corsLevel = 'low';
    corsSummary = 'The server copies back any Origin it is sent';
  }
  add({
    id: 'security.cors',
    title: 'CORS (who can read your pages)',
    level: corsLevel,
    status: probe.error ? 'skip' : corsStatus,
    summary: probe.error ? `Could not test: ${probe.error}` : corsSummary,
    evidence: acao ? [`Sent Origin: ${evil}`, `Got Access-Control-Allow-Origin: ${acao}${creds ? ' and Allow-Credentials: true' : ''}`] : [],
    why: 'If any site can read responses with the visitor\'s cookies, a malicious page can steal their data.',
    fix: 'Only allow your own domains in Access-Control-Allow-Origin. Never copy the Origin header back blindly.',
    learn: HEADERS_LEARN,
  });

  // 9. Software versions
  const leaks = [];
  if (h.server && /\d/.test(h.server)) leaks.push(`Server: ${h.server}`);
  for (const k of ['x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version']) if (h[k]) leaks.push(`${k}: ${h[k]}`);
  const gen = meta(ctx.doc, 'generator');
  if (gen && /\d/.test(gen)) leaks.push(`<meta name="generator" content="${gen}">`);
  add({
    id: 'security.versions',
    title: 'Software versions',
    level: 'low',
    status: leaks.length ? 'fail' : 'pass',
    summary: leaks.length ? 'The site tells everyone which software (and version) it runs' : 'No software versions are shown',
    evidence: leaks,
    why: 'Attackers use version numbers to look up known bugs for that exact version.',
    fix: 'nginx: server_tokens off;  PHP: expose_php = Off;  Express: app.disable("x-powered-by");  Next.js: poweredByHeader: false;  WordPress: remove the generator tag.',
  });

  // 9b. Software that no longer gets security fixes
  const eol = [];
  const php = (`${h['x-powered-by'] || ''} ${h.server || ''}`.match(/PHP\/(\d+)\.(\d+)/i) || []);
  if (php[1]) {
    const v = Number(php[1]) + Number(php[2]) / 100;
    if (v < 8.02) eol.push(`PHP ${php[1]}.${php[2]} gets no security fixes any more (PHP 8.1 ended in December 2025)`);
    else if (v < 8.03 && Date.now() < Date.parse('2027-01-01')) eol.push(`PHP ${php[1]}.${php[2]} stops getting security fixes on 31 December 2026`);
  }
  if (/Apache\/2\.2\./i.test(h.server || '')) eol.push('Apache 2.2 gets no security fixes since 2018');
  if (/Microsoft-IIS\/(6|7|7\.5|8|8\.5)\b/i.test(h.server || '')) eol.push(`${h.server} runs on a Windows Server version that gets no security fixes`);
  if (eol.length || php[1]) {
    const soon = eol.length && eol.every((x) => x.includes('stops getting'));
    add({
      id: 'security.eol',
      title: 'Server software still supported',
      level: soon ? 'low' : 'high',
      status: eol.length ? 'fail' : 'pass',
      summary: eol.length ? eol[0] : `PHP ${php[1]}.${php[2]} still gets security fixes`,
      evidence: eol.slice(1),
      why: 'Unsupported software keeps its known security bugs forever, and attackers scan for exactly these versions.',
      fix: 'Upgrade to a supported version (PHP 8.3 or newer); most hosts let you switch PHP versions in the control panel. Test the site after switching.',
    });
  }

  // 10. Debug details on error pages: see finish(), which also reads every error answer.

  // 11. security.txt
  const st = await ctx.client.request(`${ctx.origin}/.well-known/security.txt`, { maxBytes: 20000 });
  const stOk = st.status === 200 && /^\s*contact\s*:/im.test(st.text) && !/<html/i.test(st.text);
  const expires = stOk ? (st.text.match(/^\s*expires\s*:\s*(.+)$/im) || [])[1] : null;
  const expired = expires && !Number.isNaN(Date.parse(expires)) && Date.parse(expires) < Date.now();
  add({
    id: 'security.txt',
    title: 'security.txt (how to report bugs)',
    level: 'low',
    status: stOk && !expired ? 'pass' : 'fail',
    summary: !stOk ? 'There is no /.well-known/security.txt' : expired ? `security.txt expired on ${expires.trim()}` : 'security.txt is in place',
    why: 'It tells security researchers how to report a bug to you privately, instead of posting it publicly.',
    fix: 'Create /.well-known/security.txt with two lines: "Contact: mailto:security@yourdomain" and "Expires:" with a date up to one year ahead.',
  });
}

/** Debug details and password prompts, looked for in every answer the checks got. */
export async function finish(ctx, add) {
  const seen = ctx.seen || { errors: [], auth: [] };
  const sameHost = (u) => {
    try {
      return new URL(u).hostname === ctx.host;
    } catch {
      return false;
    }
  };

  // 10. Debug details: the home page, the "page not found" answer and other error answers
  // (not other 404s, not JavaScript or CSS files).
  const pages = [
    { url: ctx.page.url, status: ctx.page.status, text: ctx.page.text },
    ...(ctx.notFound?.text ? [{ url: ctx.notFound.url, status: ctx.notFound.status, text: ctx.notFound.text }] : []),
    ...seen.errors.filter((e) => sameHost(e.url) && e.status !== 404 && !/javascript|css|image|font/i.test(e.type)),
  ];
  const hits = [];
  const done = new Set();
  for (const p of pages) {
    if (done.has(p.url)) continue;
    done.add(p.url);
    const sign = DEBUG_SIGNS.find(([re]) => re.test(p.text));
    if (sign) hits.push({ p, name: sign[1] });
  }
  add({
    id: 'security.debug',
    title: 'Debug details on error pages',
    level: 'high',
    status: hits.length ? 'fail' : 'pass',
    summary: hits.length ? `A page shows ${hits[0].name}` : `Error pages do not show code or debug details (checked ${plural(done.size, 'answer')})`,
    evidence: hits.slice(0, 5).map((h) => `${shortPath(h.p.url)}${h.p.status >= 400 ? ` (error ${h.p.status})` : ''}: ${h.name}`),
    why: 'Debug pages and database errors show file paths, code, table names and sometimes passwords. Production sites must hide them.',
    fix: 'Turn off debug mode in production (DEBUG=False, APP_DEBUG=false, display_errors=Off, NODE_ENV=production) and show a plain error page instead of the database error.',
  });

  // 11b. Debug headers
  const dh = [...(ctx.found.debugHeaders || new Map())];
  if (dh.length) {
    const order = ['low', 'medium', 'high'];
    const level = dh.map(([n]) => DEBUG_HEADERS[n][0]).sort((a, b) => order.indexOf(b) - order.indexOf(a))[0];
    add({
      id: 'security.debug-headers',
      title: 'Debug headers',
      level,
      status: 'fail',
      summary: `The server sends debug headers: ${dh.map(([n]) => DEBUG_HEADERS[n][1]).join(', ')}`,
      evidence: dh.map(([n, x]) => `${shortPath(x.url)}: ${n}: ${describeDebugHeader(n, x.value)}`),
      why: 'Debug headers show server logs, internal names or a link to a profiler with every request, setting and query. Production must not send them.',
      fix: 'Turn off debug mode and debug tools in production (Symfony: APP_ENV=prod; remove ChromeLogger / ChromePhp), and strip internal headers like X-Backend-Server at the proxy.',
    });
  }

  // 12. Password prompts (Basic / Digest) on plain http:// (ZAP)
  const insecure = seen.auth.filter((a) => sameHost(a.url) && a.url.startsWith('http:') && /\b(basic|digest)\b/i.test(a.auth));
  if (insecure.length) {
    add({
      id: 'security.basic-auth',
      title: 'Password prompt without HTTPS',
      level: 'high',
      status: 'fail',
      summary: `The browser asks for a password over plain http://, so it travels unencrypted (${insecure[0].auth.split(/[\s,]/)[0]})`,
      evidence: [...new Set(insecure.map((a) => `${shortPath(a.url)}: WWW-Authenticate: ${a.auth.slice(0, 80)}`))].slice(0, 5),
      why: 'Basic authentication only encodes the password (base64), and Digest is weak too. Anyone on the same Wi-Fi or network can read it.',
      fix: 'Serve this page only over HTTPS (redirect http:// to https://), and prefer a normal login form or SSO over Basic authentication.',
    });
  }
}
