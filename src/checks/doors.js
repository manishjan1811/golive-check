// Admin panels, API maps and debug consoles that should not be open to the internet.
import { pool, plural } from '../util.js';
import { collect } from './code.js';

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

const API_DOCS = ['/swagger-ui/', '/swagger-ui.html', '/swagger/index.html', '/api-docs', '/v2/api-docs', '/v3/api-docs', '/swagger.json', '/openapi.json', '/api/swagger.json', '/docs', '/redoc'];
const API_DOC_SIGN = (r) => (json(r) && /"(swagger|openapi)"\s*:/.test(r.text)) || /swagger-ui|<redoc|redoc\.standalone/i.test(r.text);
const ADMIN_LOGINS = ['/admin', '/administrator/', '/wp-login.php', '/user/login'];

export async function run(ctx, add) {
  const { client, origin } = ctx;
  const get = (path, opts = {}) => client.request(origin + path, { maxBytes: 65536, cache: false, ...opts });

  // 1. Panels and debug consoles
  // Start every request group at once, then read the answers in order.
  const { files } = await collect(ctx);
  const paths = new Set(['/graphql', '/api/graphql']);
  for (const f of files) for (const m of f.text.matchAll(/["'`](\/[\w/-]{0,40}graphql)["'`]/g)) paths.add(m[1]);
  const gql = [...paths].slice(0, 5);
  const [res, docs, gr, lr] = await Promise.all([
    pool(DOORS, 6, ([path]) => get(path, path.includes('heapdump') ? { maxBytes: 64 } : {})),
    pool(API_DOCS, 6, (p) => get(p)),
    pool(gql, 3, (p) =>
      get(p, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ query: 'query { __schema { queryType { name } } }' }),
        maxBytes: 20000,
      }),
    ),
    pool(ADMIN_LOGINS, 4, (p) => client.follow(origin + p, { maxBytes: 65536 })),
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
    why: 'Introspection lists every query, mutation and field, including admin-only ones.',
    fix: 'Turn off introspection in production (for Apollo Server: introspection: false).',
  });

  // 4. Admin login pages (normal, but worth protecting)
  const logins = ADMIN_LOGINS.filter((p, i) => {
    const r = lr[i].final;
    return r.status === 200 && /type=["']?password/i.test(r.text) && new URL(r.url).origin === origin;
  });
  if (logins.length) {
    add({
      id: 'doors.logins',
      title: 'Admin login pages',
      status: 'info',
      summary: `Public login: ${logins.join(', ')}. Use long unique passwords, turn on 2FA, and limit login attempts.`,
    });
  }
}
