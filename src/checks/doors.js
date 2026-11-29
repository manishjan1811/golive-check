// Admin panels, API maps, debug consoles and login pages at addresses every bot tries.
//
// The product signatures in PANELS are adapted from nuclei-templates
// (github.com/projectdiscovery/nuclei-templates: http/exposed-panels and
// http/misconfiguration/installer), Copyright ProjectDiscovery, Inc., MIT License.
// GoLive Check only reads these pages with GET. It never tries to log in.
import { NOTES, pool, plural, resolveUrl } from '../util.js';
import { collect } from './code.js';
import { UNSAFE } from '../crawl.js';

export const group = { id: 'doors', name: 'Admin & API doors' };

const form = (r) => /<form\b/i.test(r.text);
const json = (r) => /^\s*[[{]/.test(r.text);

// [path, name, level, test, why, fix]
export const DOORS = [
  ['/phpmyadmin/', 'phpMyAdmin', 'high', (r) => /phpMyAdmin/.test(r.text) && form(r), 'A database admin panel on the internet is a top target for password guessing and known bugs.', 'Remove it from the public server, or allow it only from your own IP address or a VPN.'],
  ['/pma/', 'phpMyAdmin', 'high', (r) => /phpMyAdmin/.test(r.text) && form(r), 'A database admin panel on the internet is a top target for password guessing and known bugs.', 'Remove it from the public server, or allow it only from your own IP address or a VPN.'],
  ['/adminer.php', 'Adminer (database admin)', 'high', (r) => /Adminer/.test(r.text) && form(r), 'A database admin page on the internet is a top target for password guessing.', 'Delete adminer.php from the server after use.'],
  ['/actuator/env', 'Spring Boot actuator (settings)', 'critical', (r) => json(r) && /"propertySources"|"activeProfiles"/.test(r.text), 'It shows the app\'s settings, often with database passwords and API keys.', 'Expose only /actuator/health publicly (management.endpoints.web.exposure.include=health).'],
  ['/actuator/heapdump', 'Spring Boot heap dump', 'critical', (r) => r.buf.subarray(0, 18).toString('latin1').startsWith('JAVA PROFILE'), 'A memory dump of the running app: it contains passwords, tokens and user data.', 'Turn off the heapdump endpoint and keep actuator endpoints private.'],
  ['/console', 'Werkzeug debug console', 'critical', (r) => /Werkzeug|Interactive Console/i.test(r.text) && /console/i.test(r.text), 'The debug console runs any Python code on your server.', 'Never run Flask with debug=True in production.'],
  ['/telescope/requests', 'Laravel Telescope', 'high', (r) => /Telescope/.test(r.text) && /<title>/.test(r.text), 'Telescope shows every request, query and log entry, including user data.', 'Allow Telescope only in local development (TELESCOPE_ENABLED=false in production).'],
  ['/_profiler/', 'Symfony profiler', 'high', (r) => /Symfony Profiler/i.test(r.text), 'The profiler shows requests, settings and database queries.', 'Turn off the web profiler in production (APP_ENV=prod).'],
  ['/elmah.axd', 'ELMAH error log', 'high', (r) => /Error Log for/i.test(r.text), 'It shows full error details, cookies and request data.', 'Allow elmah.axd only for logged-in admins, or turn off remote access.'],
  ['/trace.axd', 'ASP.NET trace', 'high', (r) => /Application Trace/i.test(r.text), 'It shows recent requests with cookies and form data.', 'Set <trace enabled="false"/> in web.config.'],
];

// '/swagger-json' and '/api-json' are where NestJS serves its OpenAPI file by default.
const API_DOCS = ['/swagger-ui/', '/swagger-ui.html', '/swagger/index.html', '/api-docs', '/v2/api-docs', '/v3/api-docs', '/swagger.json', '/openapi.json', '/api/swagger.json', '/swagger-json', '/api-json', '/docs', '/redoc'];
const API_DOC_SIGN = (r) => (json(r) && /"(swagger|openapi)"\s*:/.test(r.text)) || /swagger-ui|<redoc|redoc\.standalone/i.test(r.text);

// ---------- Login pages at default addresses ----------
// Addresses that password-guessing bots try first: /login, /wp-login.php, /api/auth/login…
export const DEFAULT_LOGIN =
  /^\/(?:(?:api|rest)\/(?:v\d+\/)?)?(?:(?:auth|account|accounts|user|users|admin|administrator|member|members|customer|session|sessions|identity)\/){0,2}(?:login|log-in|log_in|signin|sign-in|sign_in|logon|authenticate)(?:\.(?:php|aspx?|jsp|do|action|html?|cfm|cgi))?\/?$/i;
const FIXED_LOGINS = ['/wp-login.php', '/admin', '/admin/', '/administrator', '/administrator/', '/user/login', '/users/sign_in'];
export const isDefaultLogin = (path) => DEFAULT_LOGIN.test(path) || FIXED_LOGINS.includes(path.toLowerCase());
/** An admin (not a customer) login: these fail, a normal login page is only info. */
export function isAdminLogin(path, cms = null) {
  const p = path.toLowerCase().replace(/\/+$/, '');
  if (p === '/wp-login.php') return true;
  if (p === '/user/login') return cms === 'Drupal'; // Drupal's admin login; elsewhere a normal user login
  return /(?:^|\/)(?:admin|administrator|wp-admin)(?:\/|\.|$)/.test(p);
}
// Login pages we open with GET and look for a password field.
const LOGIN_PROBES = ['/login', '/signin', '/admin', '/administrator/', '/wp-login.php', '/user/login', '/admin/login', '/users/sign_in', '/account/login', '/login.php'];
const PASSWORD_FIELD = /<input\b[^>]*\btype\s*=\s*["']?password\b/i;
// Login API addresses written in the site's own code. Only endpoint-style paths, never a bare "/login".
const LOGIN_IN_CODE = /["'`](\/(?:(?:api|rest)\/(?:v\d+\/)?)?(?:(?:auth|account|accounts|user|users|session|sessions|identity)\/){1,2}(?:login|signin|sign-in|sign_in|authenticate)|\/(?:api|rest)\/(?:v\d+\/)?(?:login|signin|sign-in|sign_in|authenticate))["'`?]/gi;

// Token endpoints log people in too (OAuth password grant). Only trusted from the site's own
// API docs: in JavaScript, "/oauth/token" is usually a login provider's address, not this site's.
const TOKEN_ENDPOINT = /^\/(?:(?:api|rest)\/(?:v\d+\/)?)?(?:auth|oauth2?|connect)\/token\/?$/i;

/** Login operations listed in an OpenAPI / Swagger file (works on a cut-off file too). */
export function loginsInApiDocs(text) {
  const out = [];
  for (const m of String(text).matchAll(/"(\/[^"\s]{1,120})"\s*:\s*\{\s*"(get|post|put|patch)"/gi)) {
    const path = m[1].replace(/\/+$/, '') || '/';
    if ((isDefaultLogin(path) || TOKEN_ENDPOINT.test(path)) && !out.some((o) => o.path === path)) out.push({ path, method: m[2].toUpperCase() });
  }
  return out;
}

// ---------- Product admin pages ----------
const typeOf = (r) => r.headers['content-type'] || '';
// [path ('/' = the home page we already have), product, kind, level, test, statuses]
// kind: setup = anyone can create the first admin; account = ships with a default account;
// open = no login at all; panel = admin login page; login = adds to "Login at a default address".
export const PANELS = [
  ['/ghost/api/admin/authentication/setup/', 'Ghost', 'setup', 'critical', (r) => /json/i.test(typeOf(r)) && /"setup"\s*:\s*\[\s*\{\s*"status"\s*:\s*false/.test(r.text)],
  ['/setup', 'Metabase', 'setup', 'critical', (r) => /<title>\s*metabase\s*<\/title>/i.test(r.text) && r.text.includes('"has-user-setup":false') && r.text.includes('_metabaseBootstrap')],
  ['/', 'Strapi', 'setup', 'critical', (r) => r.text.includes('Welcome to your Strapi app') && /create the first administrat(?:or|ion)/i.test(r.text)],
  ['/installation/index.php', 'Joomla', 'setup', 'critical', (r) => /html/i.test(typeOf(r)) && r.text.includes('Joomla! Web Installer') && r.text.includes('Configuration')],
  ['/login', 'Grafana', 'account', 'medium', (r) => r.text.includes('<title>Grafana</title>'), 'Grafana ships with the account admin / admin.'],
  ['/login', 'Jenkins', 'account', 'medium', (r) => /j_(?:spring|acegi)_security_check/.test(r.text) && (!!r.headers['x-jenkins'] || /resURL=|data-rooturl/.test(r.text)), 'A Jenkins admin account can run any code on the build server, so weak passwords are tried first.'],
  ['/manager/html', 'Tomcat Manager', 'account', 'high', (r) => /tomcat-users\.xml/.test(r.text) && /tomcat/i.test(r.text), 'Tomcat Manager is often set up with tomcat / tomcat or admin / admin, and it can deploy code to the server.', [200, 401]],
  ['/login', 'MinIO Console', 'account', 'high', (r) => /<title>\s*MinIO Console\s*<\/title>/i.test(r.text), 'MinIO ships with the account minioadmin / minioadmin.'],
  ['/sessions/new', 'SonarQube', 'account', 'medium', (r) => /<title>\s*SonarQube/i.test(r.text), 'SonarQube ships with the account admin / admin.'],
  ['/', 'RabbitMQ Management', 'account', 'medium', (r) => /<title>\s*RabbitMQ Management/i.test(r.text), 'RabbitMQ ships with the account guest / guest.'],
  ['/project/default', 'Supabase Studio', 'open', 'high', (r) => /html/i.test(typeOf(r)) && r.text.includes('<title>Supabase') && r.text.includes('Supabase Studio')],
  ['/_/', 'PocketBase admin', 'panel', 'medium', (r) => /<title>\s*PocketBase/i.test(r.text)],
  ['/admin/login/', 'Django admin', 'login', 'low', (r) => /Django administration|django-admin-interface/i.test(r.text)],
  ['/admin/auth/login', 'Strapi admin', 'login', 'low', (r) => /<title>\s*Strapi Admin/i.test(r.text)],
];
const slug = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');

/**
 * A redirect that also sends the page it redirects away from (execution after redirect):
 * the browser follows the redirect, but anyone who ignores it reads the page. Small
 * "Moved / Found / Redirecting to …" pages do not count.
 */
export function pageWithRedirect(r) {
  if (!r || r.status < 300 || r.status >= 400 || r.status === 304 || !r.location || !r.text) return null;
  const body = r.text.trim();
  const words = body.replace(/<script\b[\s\S]*?<\/script>|<style\b[\s\S]*?<\/style>/gi, ' ').replace(/<[^>]*>/g, ' ').split(/\s+/).filter(Boolean).length;
  const hrefs = new Set();
  for (const m of body.matchAll(/href\s*=\s*["']?([^"'\s>]+)/gi)) {
    try {
      const u = new URL(m[1], r.url).href;
      if (u !== r.location) hrefs.add(u);
    } catch {
      /* skip */
    }
  }
  const page = (body.length > r.location.length + 300 && words > 40) || hrefs.size >= 2 || /<(?:form|input|table)\b/i.test(body);
  return page ? { bytes: body.length, links: hrefs.size, words } : null;
}

export async function run(ctx, add) {
  const { client, origin } = ctx;
  const get = (path, opts = {}) => client.request(origin + path, { maxBytes: 65536, cache: false, ...opts });

  // 1. Panels and debug consoles
  // Start every request group at once, then read the answers in order.
  const { files } = await collect(ctx);
  const paths = new Set(['/graphql', '/api/graphql']);
  for (const f of files) for (const m of f.text.matchAll(/["'`](\/[\w/-]{0,40}graphql)["'`]/g)) paths.add(m[1]);
  const gql = [...paths].slice(0, 5);
  // Login links on the home page at a default address (./Login.asp, /signin…), plus the usual guesses.
  const loginUrls = LOGIN_PROBES.map((p) => origin + p);
  for (const a of ctx.doc.tags) {
    if (a.name !== 'a' || !a.attrs.href || loginUrls.length >= LOGIN_PROBES.length + 3) continue;
    const u = resolveUrl(a.attrs.href, ctx.page.url);
    if (!u || UNSAFE.test(u) || new URL(u).origin !== origin || !isDefaultLogin(new URL(u).pathname)) continue; // never a logout link
    if (!loginUrls.some((x) => new URL(x).pathname.toLowerCase() === new URL(u).pathname.toLowerCase())) loginUrls.push(u);
  }
  const panelPaths = [...new Set(PANELS.map((p) => p[0]).filter((p) => p !== '/'))];
  const introspect = 'query { __schema { queryType { name } } }';
  const [res, docs, gr, lr, pr] = await Promise.all([
    pool(DOORS, 6, ([path]) => get(path, path.includes('heapdump') ? { maxBytes: 64 } : {})),
    pool(API_DOCS, 6, (p) => get(p, { maxBytes: 3_000_000 })),
    // GraphQL: ask with GET first; POST only when the server does not answer GET queries.
    pool(gql, 3, async (p) => {
      const viaGet = await get(`${p}?query=${encodeURIComponent(introspect)}`, { headers: { accept: 'application/json', 'apollo-require-preflight': 'true' }, maxBytes: 20000 });
      if (viaGet.status === 200 && /"__schema"\s*:\s*\{/.test(viaGet.text)) return Object.assign(viaGet, { via: 'GET' });
      // A 200 GraphQL answer to GET (for example "introspection is disabled") settles it: no POST.
      // A refusal ("POST only", 405, 400) falls back to POST.
      if (viaGet.status === 200 && /json/i.test(viaGet.headers['content-type'] || '') && /"(?:data|errors)"\s*:/.test(viaGet.text)) return Object.assign(viaGet, { via: 'GET' });
      const viaPost = await get(p, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ query: introspect }),
        maxBytes: 20000,
      });
      return Object.assign(viaPost, { via: 'POST' });
    }),
    pool(loginUrls, 4, (u) => client.follow(u, { maxBytes: 200_000 })),
    pool(panelPaths, 4, (p) => client.follow(origin + p, { maxBytes: 200_000 })),
  ]);

  const open = DOORS.map((d, i) => [d, res[i]]).filter(([d, r]) => (r.status === 200 || r.status === 206) && d[3](r));
  const seen = new Set();
  for (const [[path, name, level, , why, fix]] of open) {
    if (seen.has(name)) continue;
    seen.add(name);
    add({ id: `doors.${path.replace(/[^a-z0-9]+/gi, '-').replace(/^-|-$/g, '')}`, title: `${name} is public`, level, status: 'fail', summary: `Anyone can open ${origin}${path}`, why, fix });
  }
  if (!open.length) {
    add({
      id: 'doors.panels',
      title: 'Database panels and debug consoles',
      level: 'high',
      status: 'pass',
      summary: `None of ${plural(DOORS.length, 'known panel')} (phpMyAdmin, Adminer, actuator, debug consoles…) are open`,
    });
  }

  // 2. API documentation
  const openDocs = API_DOCS.filter((p, i) => docs[i].status === 200 && API_DOC_SIGN(docs[i]));
  add({
    id: 'doors.api-docs',
    title: 'API documentation',
    level: 'medium',
    status: openDocs.length ? 'fail' : 'pass',
    summary: openDocs.length ? `A full map of your API is public at ${openDocs.slice(0, 2).map((p) => origin + p).join(' and ')}` : 'No public Swagger / OpenAPI pages found',
    why: 'API docs list every endpoint and parameter. That saves an attacker a lot of work, especially for admin or internal endpoints.',
    fix: 'Turn the docs off in production, or put them behind a login. If they are meant to be public, make sure they list only public endpoints.',
  });

  // 3. GraphQL introspection
  const intro = gql.filter((p, i) => gr[i].status === 200 && /"__schema"\s*:\s*\{/.test(gr[i].text));
  add({
    id: 'doors.graphql',
    title: 'GraphQL introspection',
    level: 'medium',
    status: intro.length ? 'fail' : 'pass',
    summary: intro.length ? `Anyone can download your whole GraphQL schema from ${origin}${intro[0]}` : `Introspection is off, or no GraphQL endpoint was found (tried ${plural(gql.length, 'path')})`,
    evidence: intro.map((p) => `${origin}${p} answered a schema query sent with ${gr[gql.indexOf(p)].via}`),
    why: 'Introspection lists every query, mutation and field, including admin-only ones.',
    fix: 'Turn off introspection in production (for Apollo Server: introspection: false).',
  });

  // 3b. Pages sent along with a redirect, on the admin and panel addresses
  const redirected = [];
  const hops = [
    ...res,
    ...lr.flatMap((n) => n.chain),
    ...pr.flatMap((n) => n.chain),
  ];
  const seenHop = new Set();
  for (const r of hops) {
    if (!r?.url || seenHop.has(r.url)) continue;
    seenHop.add(r.url);
    let u;
    try {
      u = new URL(r.url);
    } catch {
      continue;
    }
    if (u.origin !== origin) continue;
    const p = pageWithRedirect(r);
    if (p) redirected.push(`${u.pathname} → ${r.location.replace(origin, '')}: ${r.status} with ${p.bytes} bytes of page (${plural(p.links, 'link')}, ${plural(p.words, 'word')})`);
  }
  if (redirected.length) {
    add({
      id: 'doors.redirect-body',
      title: 'Page sent along with a redirect',
      level: 'high',
      status: 'fail',
      summary: `${plural(redirected.length, 'address redirects', 'addresses redirect')} to another page but also ${redirected.length === 1 ? 'sends' : 'send'} the page itself`,
      evidence: redirected.slice(0, 5),
      why: 'The browser follows the redirect, but anyone who ignores it (curl, a proxy, an attacker) reads the page that the redirect was meant to protect, often an admin page.',
      fix: 'Stop right after sending the redirect (PHP: exit; after header("Location: …"); other frameworks: return the redirect instead of continuing to render).',
    });
  }

  // 4. Login pages at default addresses
  const logins = new Map(); // path -> how we found it
  const note = (path, how) => {
    if (!logins.has(path)) logins.set(path, how);
  };
  // A site that shows a login form on every unknown address tells us nothing.
  const loginEverywhere = ctx.notFound?.status === 200 && PASSWORD_FIELD.test(ctx.notFound.text);
  loginUrls.forEach((asked, i) => {
    const p = new URL(asked).pathname;
    const r = lr[i].final;
    if (loginEverywhere || r.status !== 200 || !PASSWORD_FIELD.test(r.text)) return;
    let u;
    try {
      u = new URL(r.url);
    } catch {
      return;
    }
    if (u.origin !== origin) return; // sent to another site (single sign-on), not a login here
    const path = u.pathname;
    if (!isDefaultLogin(path) && !isDefaultLogin(p)) return;
    note(path, path === p || path === p.replace(/\/$/, '') ? `login form${i >= LOGIN_PROBES.length ? ', linked from the home page' : ''}` : `login form, opened from ${p}`);
  });
  // Product admin pages
  const softNotFound = ctx.notFound?.status === 200 ? ctx.notFound.text : null;
  for (const [path, product, kind, level, test, why = '', statuses = [200]] of PANELS) {
    const r = path === '/' ? ctx.page : pr[panelPaths.indexOf(path)].final;
    if (!r || !statuses.includes(r.status) || !r.text || (path !== '/' && r.text === softNotFound)) continue;
    let u;
    try {
      u = new URL(r.url);
    } catch {
      continue;
    }
    if (u.origin !== origin || !test(r)) continue;
    const where = `${origin}${path === '/' ? '/' : u.pathname}`;
    if (kind === 'login') {
      note(u.pathname, `${product} login`);
      continue;
    }
    const text = {
      setup: { title: `${product} setup is not finished`, summary: `Anyone can open ${where} and create the first admin account`, why: 'The first person to finish the setup becomes the admin, with full control of the site and its data.', fix: `Finish the ${product} setup now (create your admin account), or block the setup address until you do.` },
      account: { title: `${product} login is public`, summary: `${where}: ${why} GoLive Check did not try to log in.`, why: `${why} Bots try default and common passwords on these pages all day.`, fix: 'Change any default password, turn on 2FA if the product has it, and allow this page only from your own IP address or VPN.' },
      open: { title: `${product} is open to anyone`, summary: `${where} opens the ${product} dashboard without a login`, why: 'The dashboard can read, change and delete everything in the database.', fix: `Put ${product} behind a login (or basic authentication) and allow it only from your own IP address or VPN.` },
      panel: { title: `${product} panel is public`, summary: `The ${product} login page is open at ${where}`, why: 'An admin panel at its usual address is the first place password-guessing bots try.', fix: 'Use a long unique admin password and allow this page only from your own IP address or VPN.' },
    }[kind];
    add({ id: `doors.${kind === 'setup' ? 'setup-' : ''}${slug(product)}`, level, status: 'fail', evidence: [`${where} (${r.status})`], ...text });
  }

  for (const d of openDocs) {
    const i = API_DOCS.indexOf(d);
    for (const l of loginsInApiDocs(docs[i].text)) note(l.path, `${l.method} in the public API docs ${d}`);
  }
  for (const f of [{ url: ctx.page.url, text: ctx.page.text }, ...files]) {
    for (const m of f.text.matchAll(LOGIN_IN_CODE)) {
      let where = 'the HTML page';
      try {
        if (f.url !== ctx.page.url) where = new URL(f.url).pathname;
      } catch {
        /* keep the default */
      }
      note(m[1], `in the code: ${where}`);
    }
  }
  // A normal login page is fine (info). Only admin logins at their usual address fail:
  // /admin, /administrator, /wp-admin, /wp-login.php, Drupal's /user/login, /api/auth/admin/login…
  const found = [...logins.entries()];
  const admin = found.filter(([p]) => isAdminLogin(p, ctx.site?.cms));
  const normal = found.filter((f) => !admin.includes(f));
  const list = (l) => l.slice(0, 3).map(([p]) => p).join(', ');
  add({
    id: 'doors.default-login',
    title: admin.length ? 'Admin login at a default address' : 'Login pages',
    level: 'low',
    status: admin.length ? 'fail' : found.length ? 'info' : 'pass',
    summary: admin.length
      ? `Bots try these admin login addresses first: ${list(admin)}`
      : found.length
        ? `Login found at ${list(normal)}. That is normal: make sure it has a rate limit, a short lockout and 2FA.`
        : `No admin login found at the usual addresses (tried ${plural(loginUrls.length, 'address', 'addresses')}, the API docs and the code)`,
    evidence: [...admin.map(([p, how]) => `${origin}${p} (admin, ${how})`), ...normal.map(([p, how]) => `${origin}${p} (${how})`)].slice(0, 6),
    why: 'Password-guessing bots and credential-stuffing tools go straight to well-known admin addresses such as /wp-login.php, /admin and /api/auth/admin/login. One weak admin password gives away the whole site.',
    fix: 'Allow admin logins only from your own IP address or VPN (or move them to a less obvious address), limit login attempts (a rate limit plus a short lockout), turn on 2FA, and never keep default or test accounts.',
    learn: `${NOTES}/pages/web/brute-force-login.html`,
  });
}
