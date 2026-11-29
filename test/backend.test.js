import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createClient } from '../src/http.js';
import { run } from '../src/checks/backend.js';
import { FAKE } from '../demo/server.js';

// A fake Supabase / Firebase that answers like the real APIs, so --deep can be tested offline.
let server;
let base;
const seen = [];

before(async () => {
  server = http.createServer((req, res) => {
    seen.push(`${req.method} ${req.url}`);
    const authed = req.headers.apikey === FAKE.anon;
    const url = new URL(req.url, 'http://x');
    if (url.pathname === '/auth/v1/settings') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ disable_signup: false, mailer_autoconfirm: true }));
    }
    if (url.pathname === '/rest/v1/profiles' && authed) {
      res.writeHead(200, { 'content-range': '0-0/1204' });
      return res.end();
    }
    if (url.pathname === '/rest/v1/blog_posts' && authed) {
      res.writeHead(200, { 'content-range': '0-0/12' });
      return res.end();
    }
    if (url.pathname === '/rest/v1/orders' && authed) {
      res.writeHead(200, { 'content-range': '*/0' });
      return res.end();
    }
    if (url.pathname === '/storage/v1/object/list/avatars') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify([{ name: 'someone.png' }]));
    }
    if (url.pathname === '/rtdb/.json') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ users: true, orders: true }));
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => new Promise((r) => server.close(r)));

test('--deep counts readable rows without downloading them', async () => {
  const ctx = {
    opts: { deep: true, timeout: 5 },
    client: createClient({ timeout: 5000 }),
    found: {
      collected: Promise.resolve({ files: [], sources: [] }),
      supabase: {
        urls: new Set([base]),
        keys: new Map([[FAKE.anon, { kind: 'anon', ref: FAKE.ref }]]),
        tables: new Set(['profiles', 'blog_posts', 'orders', 'missing']),
        buckets: new Set(['avatars']),
        rpcs: new Set(['get_stats']),
      },
      firebase: { used: true, dbs: new Set([`${base}/rtdb`]), buckets: new Set() },
    },
  };
  const results = [];
  await run(ctx, (r) => results.push(r));
  const get = (id) => results.find((r) => r.id === id);

  const tables = get('backend.supabase.tables');
  assert.equal(tables.status, 'fail');
  assert.equal(tables.level, 'critical');
  assert.ok(tables.evidence[0].startsWith('profiles: 1,204 rows'));
  assert.ok(tables.evidence.some((e) => e.startsWith('blog_posts: 12 rows public')));
  assert.ok(!tables.evidence.some((e) => e.startsWith('orders')));

  assert.equal(get('backend.supabase.signup').status, 'fail');
  assert.equal(get('backend.supabase.storage').status, 'fail');
  assert.equal(get('backend.supabase.rpc').status, 'info');
  assert.equal(get('backend.firebase.rtdb').status, 'fail');

  // Read-only: only HEAD for tables, never GET of rows, never a call to the database function.
  assert.ok(seen.filter((s) => s.includes('/rest/v1/')).every((s) => s.startsWith('HEAD ')));
  assert.ok(!seen.some((s) => s.includes('/rpc/')));
});
