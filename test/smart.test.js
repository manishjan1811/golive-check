import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { startDemo, FAKE } from '../demo/server.js';
import { scan } from '../src/scan.js';
import { createClient } from '../src/http.js';
import { findSecrets } from '../src/checks/code.js';
import { secretLikeValues, RISKY_API } from '../src/checks/apis.js';
import { claimableService } from '../src/crawl.js';
import { INFRA_COOKIE } from '../src/checks/security.js';

const j = (...p) => p.join('');

test('new secret patterns, with placeholders left alone', () => {
  const text = [
    FAKE.dbUrl,
    FAKE.braintree,
    j('EAA', 'Cx'.repeat(45)),
    j('ya29.', 'A0bC'.repeat(10)),
    j('https://acme.webhook.office.com/webhookb2/', 'a'.repeat(30)),
    'postgres://user:password@localhost:5432/app',
    'mysql://root:${DB_PASSWORD}@db/app',
  ].join('\n');
  assert.deepEqual(findSecrets(text).map((f) => f.rule.id).sort(), ['braintree', 'database-url', 'facebook-token', 'google-oauth-token', 'office-webhook']);
});

test('secret-looking JSON values are found by their key names', () => {
  const found = secretLikeValues({ name: 'shop', smtp: { password: 'Sup3r-Secret-Value!' }, api_key: 'changeme', items: [{ token: 'abcdef0123456789abcdef' }] });
  assert.deepEqual(found.map((x) => x.key), ['smtp.password', 'items[0].token']);
});

test('risky API names are never called', () => {
  for (const p of ['/api/spawn', '/api/users/delete', '/api/orders/cancel', '/api/goto', '/api/file', '/api/logout']) assert.ok(RISKY_API.test(p), p);
  for (const p of ['/api/config', '/api/products/latest', '/api/testimonials']) assert.ok(!RISKY_API.test(p), p);
});

test('deleted cloud storage that anyone could claim', () => {
  const body = '<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>';
  assert.equal(claimableService('https://old-assets.s3.amazonaws.com/a.pdf', body), 'Amazon S3 bucket');
  assert.equal(claimableService('https://s3.amazonaws.com/old-assets/a.pdf', body), 'Amazon S3 bucket');
  assert.equal(claimableService('https://example.com/a.pdf', body), null, 'only for cloud storage hosts');
  assert.equal(claimableService('https://old-assets.s3.amazonaws.com/a.pdf', '<Error><Code>AccessDenied</Code></Error>'), null);
});

test('load balancer and CDN cookies are told apart from login cookies', () => {
  for (const n of ['AWSALB', 'AWSALBCORS', '__cf_bm', 'ARRAffinity', 'BIGipServerpool_web']) assert.ok(INFRA_COOKIE.test(n), n);
  for (const n of ['session', 'connect.sid', 'auth_token']) assert.ok(!INFRA_COOKIE.test(n), n);
});

// ---------- the bad demo now has API leaks ----------
let bad;
let report;
before(async () => {
  bad = await startDemo('bad');
  report = await scan(bad.url, { timeout: 5, pages: 3 });
});
after(() => bad.close());
const get = (id) => report.results.find((r) => r.id === id);

test('API endpoints: secrets, personal data, MCP and CORS', () => {
  assert.equal(get('api.secrets').status, 'fail');
  assert.equal(get('api.secrets').level, 'critical');
  assert.ok(get('api.database').evidence.some((e) => e.startsWith('postgres://shop:****@db.internal:5432/shop in /api/config')), 'database settings are reported by the Open database check');
  assert.ok(get('api.secrets').evidence.some((e) => e.startsWith('/api/secrets: PayPal / Braintree access token')), '/api/secrets is found next to /api/config');
  assert.equal(get('api.personal-data').status, 'fail');
  assert.equal(get('api.mcp').status, 'fail');
  assert.equal(get('api.cors').status, 'fail');
  assert.match(get('api.found').summary, /2 not called because their names suggest they change data/); // /api/orders/cancel and /api/auth/login
  const all = JSON.stringify(report);
  assert.ok(!all.includes(FAKE.dbUrl) && !all.includes(FAKE.braintree), 'secrets stay masked');
});

test('version-control folders and .htaccess', () => {
  assert.equal(get('files.svn-entries').status, 'fail');
  assert.equal(get('files.htaccess').status, 'fail');
});

test('no points for API checks when a site has no API at all', async () => {
  const good = await startDemo('good');
  try {
    const r = await scan(good.url, { timeout: 5, pages: 0, only: ['api'] });
    assert.equal(r.results.find((x) => x.id === 'api.secrets').status, 'skip');
    assert.equal(r.results.find((x) => x.id === 'api.personal-data').status, 'skip');
  } finally {
    await good.close();
  }
});

// ---------- crawler, rate limits and firewalls ----------
function server(handler) {
  return new Promise((resolve) => {
    const s = http.createServer(handler);
    s.listen(0, '127.0.0.1', () => resolve({ url: `http://127.0.0.1:${s.address().port}`, close: () => new Promise((r) => s.close(r)) }));
  });
}

test('the crawler reads the same page with other query values at most twice', async () => {
  const links = Array.from({ length: 6 }, (_, i) => `<a href="/login?ret=/page${i}">Log in</a>`).join('');
  const s = await server((req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end(`<!doctype html><html lang="en"><head><title>T ${req.url}</title></head><body><h1>Hi</h1>${links}</body></html>`);
  });
  try {
    const r = await scan(s.url, { timeout: 5, pages: 10, only: ['pages'] });
    assert.equal(r.pages.filter((p) => p.url.includes('/login')).length, 2);
    assert.ok(r.results.find((x) => x.id === 'pages.crawled').evidence.includes('4 skipped because they are the same page with other query values'));
  } finally {
    await s.close();
  }
});

test('"too many requests" gets one polite retry, and firewalls are reported', async () => {
  let hits = 0;
  const s = await server((req, res) => {
    if (req.url === '/limited' && hits++ === 0) {
      res.writeHead(429, { 'retry-after': '1' });
      return res.end();
    }
    if (req.url === '/limited') {
      res.writeHead(200);
      return res.end('ok');
    }
    res.writeHead(403, { 'content-type': 'text/html' });
    res.end('<title>Just a moment...</title><div id="cf-chl-widget"></div>');
  });
  try {
    const c = createClient({ timeout: 5000 });
    const r = await c.request(`${s.url}/limited`, { cache: false });
    assert.equal(r.status, 200);
    assert.equal(c.stats.retried, 1);
    await c.request(`${s.url}/other`, { cache: false });
    assert.equal(c.stats.challenged, 1);
  } finally {
    await s.close();
  }
});

test('same page with other query values is not a duplicate title', async () => {
  const { dupes } = await import('../src/checks/pages.js');
  const p = (u, title) => ({ finalUrl: `https://x.test${u}`, title });
  const pages = [p('/', 'Blog'), p('/default.aspx', 'Blog'), p('/Comments.aspx?id=0', 'Comments'), p('/Comments.aspx?id=3', 'Comments'), p('/about', 'Shop'), p('/contact', 'Shop')];
  const d = dupes(pages, 'title');
  assert.equal(d.length, 1);
  assert.deepEqual(d[0][1].map((x) => x.finalUrl), ['https://x.test/about', 'https://x.test/contact']);
});
