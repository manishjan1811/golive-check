// The four GET-only checks added in 1.5.0: default login address, folder listings,
// full server paths and open database settings.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { startDemo, FAKE } from '../demo/server.js';
import { scan } from '../src/scan.js';
import { parseHTML } from '../src/html.js';
import { findServerPaths, isListing, listingEntries, folderCandidates } from '../src/checks/files.js';
import { isDefaultLogin, loginsInApiDocs } from '../src/checks/doors.js';
import { dbConfigs, describeDbUrl, internalDbHost } from '../src/checks/apis.js';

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
  assert.ok(login.evidence.some((e) => e.endsWith('/login (login form)')));
  assert.ok(login.evidence.some((e) => e.endsWith('/api/auth/login (in the code: /assets/chunk-lazy.js)')));

  const listing = get(badReport, 'files.listing');
  assert.equal(listing.status, 'fail');
  assert.ok(listing.evidence.some((e) => e.endsWith('/static/vendor/ (2 entries: slick/, old-backup.zip)')), 'found in a parent folder of a loaded file');

  const paths = get(badReport, 'files.paths');
  assert.equal(paths.status, 'fail');
  assert.deepEqual(paths.evidence, ['/info.php (error 500): /var/www/shop/info.php']);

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

test('a Broken Crystals-like single-page app: all four are caught with GET only', async () => {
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
    if (path === '/swagger-json') return send(200, 'application/json', JSON.stringify({ openapi: '3.0.0', paths: { '/api/auth/login': { post: {} }, '/api/products': { get: {} } } }));
    if (path === '/vendor/') return send(200, 'text/html', '<head><title>Index of /vendor/</title></head><body><h1>Index of /vendor/</h1><a href="/">../</a><a href="/vendor/slick">slick</a><a href="/vendor/wow">wow</a></body>');
    if (path === '/nginx.conf') return send(200, 'text/plain', 'server {\n  root /var/www/html;\n  location /api { proxy_pass http://nodejs:3000; }\n}\n');
    if (path.startsWith('/api/')) return send(404, 'application/json', '{"success":false,"error":{"kind":"user_input","message":"Not Found"}}');
    return send(200, 'text/html', spa); // every other address: the app shell
  });
  try {
    const r = await scan(s.url, { timeout: 5, pages: 2 });
    const f = (id) => r.results.find((x) => x.id === id);
    assert.equal(f('doors.default-login').status, 'fail');
    assert.ok(f('doors.default-login').evidence.some((e) => e.endsWith('/api/auth/login (POST in the public API docs /swagger-json)')));
    assert.equal(f('files.listing').status, 'fail');
    assert.ok(f('files.listing').evidence.some((e) => e.endsWith('/vendor/ (2 entries: slick, wow)')));
    assert.equal(f('files.paths').status, 'fail');
    assert.ok(f('files.paths').evidence.includes('/nginx.conf: /var/www/html'));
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
    assert.equal(login.status, 'fail');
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
