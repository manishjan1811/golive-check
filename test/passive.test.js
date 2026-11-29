// The four GET-only checks added in 1.5.0: default login address, folder listings,
// full server paths and open database settings.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { startDemo, FAKE } from '../demo/server.js';
import { scan } from '../src/scan.js';
import { parseHTML } from '../src/html.js';
import { findServerPaths, isListing, listingEntries, folderCandidates, listingMatches } from '../src/checks/files.js';
import { isDefaultLogin, loginsInApiDocs } from '../src/checks/doors.js';
import { dbConfigs, describeDbUrl, internalDbHost } from '../src/checks/apis.js';
import { DEBUG_SIGNS } from '../src/checks/security.js';

const j = (...p) => p.join('');

// ---------- small pieces ----------
test('full server paths are found in error messages and leaked files', () => {
  assert.deepEqual(findServerPaths('<b>Warning</b>: include(a.php): failed to open stream in <b>/var/www/html/index.php</b> on line <b>12</b>', { html: true }), ['/var/www/html/index.php']);
  assert.deepEqual(findServerPaths('{"error":"x","location":"/usr/src/app/dist/products/products.controller.js"}'), ['/usr/src/app/dist/products/products.controller.js']);
  assert.deepEqual(findServerPaths('{"error":"ENOENT: no such file or directory, access \'/usr/src/app/a.txt\'"}'), ['/usr/src/app/a.txt']);
  assert.deepEqual(findServerPaths('<th>Physical Path</th><td>C:\\inetpub\\wwwroot\\login.aspx</td>', { html: true }), ['C:\\inetpub\\wwwroot\\login.aspx']);
  assert.deepEqual(findServerPaths('Error: boom\n    at Object.<anonymous> (/app/server.js:10:5)', { html: true }), ['/app/server.js']);
  assert.deepEqual(findServerPaths('#error_log /var/log/nginx/error.log;\n  root /var/www/html;\n'), ['/var/www/html'], 'commented lines are left out');
  // the request path itself is cut off at the start of the disk path, so it is still a leak
  assert.deepEqual(findServerPaths('Fatal error: x in /var/www/shop/info.php', { html: true, skip: '/info.php' }), ['/var/www/shop/info.php']);
});

test('no false alarms for links, tutorials and echoed addresses', () => {
  assert.deepEqual(findServerPaths('<p>Put your files in /var/www/html and restart nginx.</p>', { html: true }), [], 'no error message nearby');
  assert.deepEqual(findServerPaths('<p>Warning: new prices</p><a href="/app/dashboard">Go</a><img src="/home/banner.png">', { html: true }), [], 'links are not disk paths');
  assert.deepEqual(findServerPaths('<a href="https://example.com/var/www/x">x</a>', { html: true }), []);
  assert.deepEqual(findServerPaths('Cannot GET /app/etc/env.php', { skip: '/app/etc/env.php' }), [], 'the server only repeated our address');
  assert.deepEqual(findServerPaths('<p>Exception handling in /blog/home/posts</p>', { html: true }), []);
});

test('folder listing pages and their entries', () => {
  assert.ok(isListing('<head><title>Index of /vendor/</title></head>'));
  assert.ok(isListing('<pre><A HREF="/">[To Parent Directory]</A><br><br> 1/1/2025 &lt;dir&gt; <A HREF="/img/">img</A>'), 'IIS');
  assert.ok(isListing('<title>Directory listing for /files/</title>'), 'Python http.server');
  assert.ok(!isListing('<title>Index of products</title><h1>Our index of / categories</h1>'), 'a normal page about an index');
  assert.deepEqual(listingEntries('<a href="/">../</a><a href="?C=N;O=D">Name</a><a href="/v/slick/">slick/</a><a href="wow/">wow/</a>'), ['slick/', 'wow/']);
});

test('folders to check come from the files the page loads, parents included, shallow first', () => {
  const html = `<link rel="stylesheet" href="/assets/vendor/bootstrap/css/b.css"><script src="/vendor/slick/slick.js"></script>
    <script src="/api/config"></script><img src="https://cdn.example.net/x/y.png"><link rel="canonical" href="/blog/post/">`;
  const ctx = { doc: parseHTML(html), page: { url: 'https://shop.example/' }, origin: 'https://shop.example', site: {} };
  const dirs = folderCandidates(ctx);
  assert.deepEqual(dirs.slice(0, 4), ['/vendor/', '/assets/', '/uploads/', '/images/'], 'top folders first, then common upload folders');
  assert.ok(dirs.includes('/vendor/slick/') && dirs.includes('/assets/vendor/'), 'parent folders are included');
  assert.ok(!dirs.some((d) => d.startsWith('/api') || d.startsWith('/x/') || d.startsWith('/blog')), 'no API folders, other sites or page links');
});

test('default login addresses', () => {
  for (const p of ['/login', '/Login.asp', '/login.aspx', '/signin', '/wp-login.php', '/admin', '/admin/login/', '/users/sign_in', '/api/auth/login', '/api/auth/admin/login', '/api/v1/auth/signin', '/auth/login']) assert.ok(isDefaultLogin(p), p);
  for (const p of ['/userlogin', '/blog/login-tips', '/my-account/', '/api/auth/jwt/validate', '/loginhelp']) assert.ok(!isDefaultLogin(p), p);
  const spec = '{"openapi":"3.0.0","paths":{"/api/render":{"post":{}},"/api/auth/login":{"post":{"x":1}},"/api/auth/admin/login": { "post":{}},"/api/users/{id}":{"get":{}}}}';
  assert.deepEqual(loginsInApiDocs(spec), [{ path: '/api/auth/login', method: 'POST' }, { path: '/api/auth/admin/login', method: 'POST' }]);
  assert.deepEqual(loginsInApiDocs(spec.slice(0, 90)), [{ path: '/api/auth/login', method: 'POST' }], 'works on a cut-off file');
});

test('database settings: found, described without the password, placeholders skipped', () => {
  const found = dbConfigs({
    development: { username: 'root', password: 'root', database: 'dev', host: 'dbhost', dialect: 'mysql' },
    test: { username: 'u', password: '${DB_PASSWORD}', host: 'h', database: 'x' },
    staging: { host: 'db', password: 'password', user: 'app' },
    knex: { client: 'pg', connection: { host: 'db.example.com', user: 'app', password: 'S3cret-Value-1', database: 'app' } },
    ui: { host: 'example.com', password: 'Not-A-Db-Setting-1' },
  });
  assert.deepEqual(found.map((f) => f.path), ['development', 'knex.connection']);
  assert.deepEqual(describeDbUrl(j('postgres://bc', ':', 'bc', '@postgres:5432/bc')), { shown: 'postgres://bc:****@postgres:5432/bc', host: 'postgres' });
  for (const h of ['postgres', 'localhost', 'db.internal', '10.0.0.5', 'mysql.svc']) assert.ok(internalDbHost(h), h);
  for (const h of ['db.example.com', '34.120.1.2']) assert.ok(!internalDbHost(h), h);
});

// ---------- the demo sites ----------
let bad;
let good;
let badReport;
let goodReport;
before(async () => {
  bad = await startDemo('bad');
  good = await startDemo('good');
  badReport = await scan(bad.url, { timeout: 5, pages: 3 });
  goodReport = await scan(good.url, { timeout: 5, pages: 3 });
});
after(async () => {
  await bad.close();
  await good.close();
});
const get = (report, id) => report.results.find((r) => r.id === id);

test('the bad demo fails all four, with evidence', () => {
  const login = get(badReport, 'doors.default-login');
  assert.equal(login.status, 'fail');
  assert.equal(login.level, 'low');
  assert.equal(login.title, 'Admin login at a default address');
  assert.equal(login.evidence[0], `${bad.url}/admin/login (admin, login form, opened from /admin)`);
  assert.ok(login.evidence.includes(`${bad.url}/login (login form)`), 'a normal login is listed, but is not why it fails');
  assert.ok(login.evidence.includes(`${bad.url}/api/auth/login (in the code: /assets/chunk-lazy.js)`));

  const listing = get(badReport, 'files.listing');
  assert.equal(listing.status, 'fail');
  assert.ok(listing.evidence.some((e) => e.endsWith('/static/vendor/ (2 entries: slick/, old-backup.zip)')), 'found in a parent folder of a loaded file');

  const paths = get(badReport, 'files.paths');
  assert.equal(paths.status, 'fail');
  assert.ok(paths.evidence.includes('/info.php (error 500): /var/www/shop/info.php'));

  const db = get(badReport, 'api.database');
  assert.equal(db.status, 'fail');
  assert.equal(db.level, 'critical', 'one of the hosts is a public name');
  assert.ok(db.evidence.includes('postgres://shop:****@db.internal:5432/shop in /api/config (host "db.internal" is an internal name)'));
  assert.ok(db.evidence.some((e) => e.startsWith('/config.json → production: mysql database "shop_prod" on mysql.shop-demo.example, user shop_admin, password ****')));
  assert.equal(get(badReport, 'code.secret.database-url'), undefined, 'reported once, by the Open database check');
  assert.ok(!get(badReport, 'api.secrets').evidence.some((e) => /config\.json|Database/.test(e)), 'not repeated under API secrets');

  const all = JSON.stringify(badReport);
  for (const secret of [FAKE.dbUrl, FAKE.dbPass, 'Demo-Pass-123']) assert.ok(!all.includes(secret), 'database passwords stay hidden');
});

test('the good demo passes all four', () => {
  for (const id of ['doors.default-login', 'files.listing', 'files.paths', 'api.database']) assert.equal(get(goodReport, id).status, 'pass', id);
});

// ---------- a local copy of how Broken Crystals shows these problems ----------
function server(handler) {
  return new Promise((resolve) => {
    const s = http.createServer(handler);
    s.listen(0, '127.0.0.1', () => resolve({ url: `http://127.0.0.1:${s.address().port}`, close: () => new Promise((r) => s.close(r)) }));
  });
}

test('a Broken Crystals-like single-page app: login, listing and database are caught with GET only', async () => {
  const methods = new Set();
  const spa = '<!doctype html><html lang="en"><head><title>Crystals</title><script id="config" type="application/json" src="/api/config"></script><link href="/vendor/slick/slick.css" rel="stylesheet"><script type="module" src="/assets/index-demo.js"></script></head><body><div id="root"></div></body></html>';
  const s = await server((req, res) => {
    methods.add(req.method);
    const path = new URL(req.url, 'http://x').pathname;
    const send = (status, type, body) => {
      res.writeHead(status, { 'content-type': type });
      res.end(body);
    };
    if (path === '/api/config') return send(200, 'application/json', JSON.stringify({ sql: j('postgres://bc', ':', 'bc', '@postgres:5432/bc'), awsBucket: 'https://bucket.example' }));
    if (path === '/assets/index-demo.js') return send(200, 'application/javascript', 'const Auth="/api/auth";const login=(d)=>fetch(`${Auth}/login`,{method:"post",body:d});');
    if (path === '/swagger-json') return send(200, 'application/json', JSON.stringify({ openapi: '3.0.0', paths: { '/api/auth/admin/login': { post: {} }, '/api/auth/login': { post: {} }, '/api/products': { get: {} } } }));
    if (path === '/vendor/') return send(200, 'text/html', '<head><title>Index of /vendor/</title></head><body><h1>Index of /vendor/</h1><a href="/">../</a><a href="/vendor/slick">slick</a><a href="/vendor/wow">wow</a></body>');
    if (path === '/nginx.conf') return send(200, 'text/plain', 'server {\n  root /var/www/html;\n  location /api { proxy_pass http://nodejs:3000; }\n}\n');
    if (path.startsWith('/api/')) return send(404, 'application/json', '{"success":false,"error":{"kind":"user_input","message":"Not Found"}}');
    return send(200, 'text/html', spa); // every other address: the app shell
  });
  try {
    const r = await scan(s.url, { timeout: 5, pages: 2 });
    const f = (id) => r.results.find((x) => x.id === id);
    assert.equal(f('doors.default-login').status, 'fail');
    assert.ok(f('doors.default-login').evidence.some((e) => e.endsWith('/api/auth/admin/login (admin, POST in the public API docs /swagger-json)')));
    assert.ok(f('doors.default-login').evidence.some((e) => e.endsWith('/api/auth/login (POST in the public API docs /swagger-json)')));
    assert.equal(f('files.listing').status, 'fail');
    assert.ok(f('files.listing').evidence.some((e) => e.endsWith('/vendor/ (2 entries: slick, wow)')));
    // Paths inside a leaked config file are part of that finding, not a separate "disclosure".
    assert.equal(f('files.nginx-conf').status, 'fail');
    assert.equal(f('files.paths').status, 'pass');
    assert.equal(f('api.database').status, 'fail');
    assert.equal(f('api.database').level, 'high', 'the host "postgres" is an internal name');
    assert.ok(f('api.database').evidence.includes('postgres://bc:****@postgres:5432/bc in /api/config (host "postgres" is an internal name)'));
    assert.ok([...methods].every((m) => ['GET', 'HEAD', 'POST'].includes(m)));
  } finally {
    await s.close();
  }
});

test('no false alarms: login form on every page, a tutorial about /var/www, and a JSON 404', async () => {
  const page = '<!doctype html><html lang="en"><head><title>Docs</title></head><body><p>Upload your site to /var/www/html and reload nginx.</p><form><input type="password" name="p"></form></body></html>';
  const s = await server((req, res) => {
    const path = new URL(req.url, 'http://x').pathname;
    if (path === '/') {
      res.writeHead(200, { 'content-type': 'text/html' });
      return res.end(page);
    }
    if (path.startsWith('/app/')) {
      res.writeHead(404, { 'content-type': 'text/html' });
      return res.end(`<pre>Cannot GET ${path}</pre>`);
    }
    res.writeHead(200, { 'content-type': 'text/html' });
    return res.end(page); // a login form on every address
  });
  try {
    const r = await scan(s.url, { timeout: 5, pages: 0, only: ['files', 'doors'] });
    const f = (id) => r.results.find((x) => x.id === id);
    assert.equal(f('doors.default-login').status, 'pass', 'the same login form is shown on every address');
    assert.equal(f('files.paths').status, 'pass');
    assert.equal(f('files.listing').status, 'pass');
  } finally {
    await s.close();
  }
});

test('a login linked from the home page is found, and a logout link is never opened', async () => {
  const asked = [];
  const s = await server((req, res) => {
    asked.push(req.url);
    const path = new URL(req.url, 'http://x').pathname;
    res.writeHead(path === '/Account/Logon.aspx' || path === '/' ? 200 : 404, { 'content-type': 'text/html' });
    if (path === '/') return res.end('<!doctype html><html lang="en"><head><title>Bank</title></head><body><a href="./Account/Logon.aspx?ReturnUrl=%2F">Sign in</a><a href="/Account/Logon.aspx?action=logout">Log out</a><a href="/logon.aspx/logout">x</a></body></html>');
    if (path === '/Account/Logon.aspx') return res.end('<form method="post"><input name="u"><input type="password" name="p"></form>');
    return res.end('<h1>Not found</h1>');
  });
  try {
    const r = await scan(s.url, { timeout: 5, pages: 0, only: ['doors'] });
    const login = r.results.find((x) => x.id === 'doors.default-login');
    assert.equal(login.status, 'info', 'a normal login page is fine');
    assert.match(login.summary, /That is normal: make sure it has a rate limit/);
    assert.deepEqual(login.evidence, [`${s.url}/Account/Logon.aspx (login form, linked from the home page)`]);
    assert.ok(!asked.some((u) => /logout/i.test(u)), 'logout links are never opened');
  } finally {
    await s.close();
  }
});

test('a database address in the HTML is found with or without the code check, and only once', async () => {
  const dsn = j('mongodb+srv://app', ':', 'Real-Pass-789', '@cluster0.mongo-demo.example/shop');
  const s = await server((req, res) => {
    res.writeHead(new URL(req.url, 'http://x').pathname === '/' ? 200 : 404, { 'content-type': 'text/html' });
    res.end(`<!doctype html><html lang="en"><head><title>App</title><script>window.cfg={db:"${dsn}"}</script></head><body><h1>App</h1></body></html>`);
  });
  try {
    for (const only of [null, ['api']]) {
      const r = await scan(s.url, { timeout: 5, pages: 0, only });
      const db = r.results.find((x) => x.id === 'api.database');
      assert.equal(db.status, 'fail', `only: ${only}`);
      assert.equal(db.level, 'critical', 'a public host name');
      assert.deepEqual(db.evidence, ['mongodb+srv://app:****@cluster0.mongo-demo.example/shop in the HTML page']);
      assert.ok(!JSON.stringify(r).includes('Real-Pass-789'));
    }
  } finally {
    await s.close();
  }
});

// ---------- every answer is looked at: error pages, crawled pages, password prompts ----------
test('listing signs only count in the right kind of answer, for the folder asked for', () => {
  assert.ok(!isListing('var t="<title>Index of /a/</title>"', 'application/javascript'), 'text inside a JavaScript file');
  assert.ok(isListing('<?xml version="1.0"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>b</Name><Contents><Key>backup.sql</Key></Contents></ListBucketResult>', 'application/xml'), 'storage bucket');
  assert.deepEqual(listingEntries('<ListBucketResult><Contents><Key>backup.sql</Key></Contents><Contents><Key>a/b.png</Key></Contents></ListBucketResult>'), ['backup.sql', 'a/b.png']);
  assert.ok(listingMatches('<title>Index of /vendor/</title>', '/vendor/'));
  assert.ok(listingMatches('<title>Index of /vendor/</title>', '/static/vendor/'), 'a proxy may add a prefix');
  assert.ok(!listingMatches('<title>Index of /images/</title>', '/uploads/'), 'a listing of another folder');
});

test('in other error answers a path needs a file name, an error word or a key like "stack"', () => {
  assert.deepEqual(findServerPaths('{"docs":"/usr/share/doc/api"}', { strict: true }), []);
  assert.deepEqual(findServerPaths('{"location":"/usr/src/app/dist"}', { strict: true }), ['/usr/src/app/dist']);
  assert.deepEqual(findServerPaths('{"message":"see /var/www/app/x.php"}', { strict: true }), ['/var/www/app/x.php']);
  assert.deepEqual(findServerPaths('Moved to https://cdn.example/var/www/x.php', { strict: true }), [], 'web addresses are removed first');
});

test('the bad demo: database error and server path in an API error, password prompt on http, setup and Tomcat Manager', () => {
  const debug = get(badReport, 'security.debug');
  assert.equal(debug.status, 'fail');
  assert.ok(debug.evidence.includes('/api/products/search (error 500): a MySQL error message'));
  assert.ok(get(badReport, 'files.paths').evidence.includes('/api/products/search (error 500): /srv/shop/src/db.js'));
  const auth = get(badReport, 'security.basic-auth');
  assert.equal(auth.status, 'fail');
  assert.equal(auth.level, 'high');
  assert.deepEqual(auth.evidence, ['/manager/html: WWW-Authenticate: Basic realm="Tomcat Manager Application"']);
  const tomcat = get(badReport, 'doors.tomcat-manager');
  assert.equal(tomcat.status, 'fail');
  assert.match(tomcat.summary, /GoLive Check did not try to log in/);
  assert.equal(get(badReport, 'doors.setup-ghost').level, 'critical');
  for (const id of ['security.debug', 'security.basic-auth', 'doors.tomcat-manager', 'doors.setup-ghost']) assert.equal(get(goodReport, id)?.status ?? 'pass', 'pass', id);
});

test('a folder listing found by the crawler, and a storage bucket that lists its files', async () => {
  const s = await server((req, res) => {
    const path = new URL(req.url, 'http://x').pathname;
    if (path === '/') {
      res.writeHead(200, { 'content-type': 'text/html' });
      return res.end('<!doctype html><html lang="en"><head><title>Shop</title></head><body><h1>Shop</h1><a href="/downloads/">Price lists</a></body></html>');
    }
    if (path === '/downloads/') {
      res.writeHead(200, { 'content-type': 'text/html' });
      return res.end('<html><head><title>Index of /downloads/</title></head><body><h1>Index of /downloads/</h1><a href="../">../</a><a href="prices-2026.xlsx">prices-2026.xlsx</a></body></html>');
    }
    res.writeHead(404, { 'content-type': 'text/html' });
    return res.end('<h1>Not found</h1>');
  });
  const bucket = await server((req, res) => {
    res.writeHead(200, { 'content-type': 'application/xml' });
    res.end('<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>shop-assets</Name><Contents><Key>backup.sql</Key></Contents></ListBucketResult>');
  });
  try {
    const r = await scan(s.url, { timeout: 5, pages: 3, only: ['files', 'pages'] });
    assert.deepEqual(r.results.find((x) => x.id === 'files.listing').evidence, [`${s.url}/downloads/ (1 entry: prices-2026.xlsx)`]);
    const b = await scan(bucket.url, { timeout: 5, pages: 0, only: ['files'] });
    assert.deepEqual(b.results.find((x) => x.id === 'files.listing').evidence, [`${bucket.url}/ (storage bucket listing) (1 entry: backup.sql)`]);
  } finally {
    await s.close();
    await bucket.close();
  }
});

test('GraphQL introspection is asked with GET first, and POST is not sent when GET works', async () => {
  const methods = [];
  const s = await server((req, res) => {
    const u = new URL(req.url, 'http://x');
    if (u.pathname === '/graphql') methods.push(req.method);
    if (u.pathname === '/graphql' && req.method === 'GET' && u.searchParams.get('query')?.includes('__schema')) {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end('{"data":{"__schema":{"queryType":{"name":"Query"}}}}');
    }
    res.writeHead(404, { 'content-type': 'text/html' });
    return res.end('<h1>Not found</h1>');
  });
  try {
    const r = await scan(s.url, { timeout: 5, pages: 0, only: ['doors'] });
    const g = r.results.find((x) => x.id === 'doors.graphql');
    assert.equal(g.status, 'fail');
    assert.deepEqual(g.evidence, [`${s.url}/graphql answered a schema query sent with GET`]);
    assert.deepEqual(methods, ['GET']);
  } finally {
    await s.close();
  }
});

test('product pages: found by their signature, never on a catch-all page', async () => {
  const grafana = '<!doctype html><html lang="en"><head><title>Grafana</title></head><body><div id="reactRoot"></div></body></html>';
  const real = await server((req, res) => {
    const path = new URL(req.url, 'http://x').pathname;
    res.writeHead(path === '/login' || path === '/' ? 200 : 404, { 'content-type': 'text/html' });
    res.end(path === '/login' || path === '/' ? grafana : '<h1>Not found</h1>');
  });
  const catchAll = await server((req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end(grafana); // the same page on every address
  });
  try {
    const r = await scan(real.url, { timeout: 5, pages: 0, only: ['doors'] });
    const g = r.results.find((x) => x.id === 'doors.grafana');
    assert.equal(g?.status, 'fail');
    assert.equal(g.level, 'medium');
    assert.match(g.summary, /admin \/ admin\. GoLive Check did not try to log in\./);
    const c = await scan(catchAll.url, { timeout: 5, pages: 0, only: ['doors'] });
    assert.equal(c.results.find((x) => x.id === 'doors.grafana'), undefined, 'the same page is shown for every address');
  } finally {
    await real.close();
    await catchAll.close();
  }
});

test('API docs: token endpoints count as logins; JavaScript "/oauth/token" does not', () => {
  assert.deepEqual(loginsInApiDocs('{"paths":{"/oauth/token":{"post":{}},"/api/auth/token":{"post":{}},"/api/tokens":{"get":{}}}}').map((l) => l.path), ['/oauth/token', '/api/auth/token']);
  assert.ok(!isDefaultLogin('/oauth/token'), 'not from code or links');
});

test('debug signs: the detailed ASP.NET page counts, its safe "remote users cannot see this" pages do not', () => {
  const sign = (t) => DEBUG_SIGNS.find(([re]) => re.test(t))?.[1] || null;
  const safeTrace = "<h1>Server Error in '/' Application.<hr></h1><h2><i>Trace Error</i></h2><b>Description: </b>The current trace settings prevent trace.axd from being viewed remotely (for security reasons).";
  const safeRuntime = "<h1>Server Error in '/' Application.</h1><h2><i>Runtime Error</i></h2><b>Description: </b>The current custom error settings for this application prevent the details of the application error from being viewed remotely.";
  const detailed = "<h1>Server Error in '/' Application.</h1><h2><i>Object reference not set to an instance of an object.</i></h2><b> Exception Details: </b>System.NullReferenceException<br><b>Stack Trace:</b> <pre>[NullReferenceException] Shop.Cart.Load()</pre>";
  assert.equal(sign(safeTrace), null);
  assert.equal(sign(safeRuntime), null);
  assert.equal(sign(detailed), 'the ASP.NET error page');
  assert.equal(sign("<p>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '' at line 1</p>"), 'a MySQL error message');
  assert.equal(sign('ORA-00933: SQL command not properly ended'), 'an Oracle database error message');
  assert.equal(sign('<p>Our database runs on Oracle and MySQL.</p>'), null);
});

test('server paths inside a leaked file are not counted twice; in an API answer they are', async () => {
  const s = await server((req, res) => {
    const path = new URL(req.url, 'http://x').pathname;
    const send = (status, type, body) => {
      res.writeHead(status, { 'content-type': type });
      res.end(body);
    };
    if (path === '/') return send(200, 'text/html', '<!doctype html><html lang="en"><head><title>App</title></head><body><h1>App</h1><script>fetch("/api/report")</script></body></html>');
    if (path === '/nginx.conf') return send(200, 'text/plain', 'server {\n  root /var/www/html;\n  location / { try_files $uri =404; }\n}\n');
    if (path === '/api/report') return send(200, 'application/json', JSON.stringify({ ok: false, error: 'cannot render', location: '/usr/src/app/dist/report.controller.js' }));
    return send(404, 'text/html', '<h1>Not found</h1>');
  });
  try {
    const r = await scan(s.url, { timeout: 5, pages: 0, only: ['files', 'api'] });
    assert.equal(r.results.find((x) => x.id === 'files.nginx-conf').status, 'fail');
    assert.deepEqual(r.results.find((x) => x.id === 'files.paths').evidence, ['/api/report: /usr/src/app/dist/report.controller.js'], 'a 200 error answer from an API counts');
  } finally {
    await s.close();
  }
});
