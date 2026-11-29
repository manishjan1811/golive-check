import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { startDemo, FAKE } from '../demo/server.js';
import { scan } from '../src/scan.js';
import { createClient } from '../src/http.js';
import { parseHTML } from '../src/html.js';
import { detectSite } from '../src/detect.js';
import { findLibraries } from '../src/checks/code.js';
import { compareVersions } from '../src/checks/cms.js';
import * as domain from '../src/checks/domain.js';
import { makeResolver } from '../src/checks/domain.js';
import * as payments from '../src/checks/payments.js';

const site = (html, headers = {}, found = {}) => detectSite({ page: { headers }, doc: parseHTML(html), found });

test('detects the kind of site', () => {
  assert.equal(site('<meta name="generator" content="WordPress 6.8"><body class="woocommerce">').label, 'Online shop · WordPress + WooCommerce');
  assert.equal(site('<script src="//cdn.shopify.com/s/files/x.js"></script>').category, 'ecommerce');
  assert.equal(site('<script src="/wp-content/themes/x/a.js"></script><p>Blog</p>').label, 'CMS website · WordPress');
  assert.equal(
    site('<div id="__next"></div><script src="/_next/static/chunks/main.js"></script>', {}, { supabase: { urls: new Set(['https://x.supabase.co']) } }).label,
    'Web app · Next.js + Supabase',
  );
  assert.equal(site('<html><body><h1>Hi</h1><a href="/about">About</a></body></html>').label, 'Website');
  assert.equal(site('<a href="/cart/">Cart</a>').category, 'ecommerce');
});

test('version comparison', () => {
  assert.equal(compareVersions('6.2.1', '6.8.2'), -1);
  assert.equal(compareVersions('6.8', '6.8.0'), 0);
  assert.equal(compareVersions('10.2.1', '9.9.9'), 1);
});

test('finds old libraries in addresses and banners', () => {
  const found = findLibraries([
    {
      label: 't',
      text: [
        'https://code.jquery.com/jquery-3.4.1.min.js',
        '/wp-includes/js/jquery/jquery.min.js?ver=3.7.1',
        '/*! jQuery UI - v1.13.2 - 2022',
        '/*! @license DOMPurify 3.1.6 |',
        'https://ajax.googleapis.com/ajax/libs/angularjs/1.8.2/angular.min.js',
      ].join('\n'),
    },
  ]);
  const old = found.filter((f) => f.lib.old(f.version)).map((f) => `${f.lib.name} ${f.version}`);
  assert.deepEqual(old.sort(), ['AngularJS 1.8.2', 'jQuery 3.4.1']);
});

// ---------- the WordPress shop demo ----------
let shop;
let shopReport;
before(async () => {
  shop = await startDemo('shop');
  shopReport = await scan(shop.url, { timeout: 5, wpApi: `${shop.url}/wpapi`, osvBase: `${shop.url}/osv` });
});
after(() => shop.close());

const get = (id) => shopReport.results.find((r) => r.id === id);

test('the shop demo is recognised as a WordPress + WooCommerce shop', () => {
  assert.equal(shopReport.site.category, 'ecommerce');
  assert.equal(shopReport.site.label, 'Online shop · WordPress + WooCommerce');
  assert.deepEqual(shopReport.site.payments, ['Razorpay']);
});

test('the shop demo fails the WordPress, door and shop checks it should', () => {
  for (const id of [
    'code.libraries',
    'code.third-party',
    'files.listing',
    'doors.phpmyadmin',
    'doors.api-docs',
    'doors.graphql',
    'cms.wp-core',
    'cms.wp-plugins',
    'cms.wp-users',
    'cms.wp-xmlrpc',
    'payments.policies',
    'payments.product-schema',
  ]) {
    assert.equal(get(id)?.status, 'fail', `expected ${id} to fail`);
  }
  assert.equal(get('code.third-party').level, 'critical'); // polyfill.io
  assert.equal(get('cms.wp-install').status, 'pass');
  assert.match(get('cms.wp-core').summary, /6\.2\.1 is out of date \(latest is 6\.8\.2\)/);
  assert.deepEqual(get('cms.wp-plugins').evidence.slice(0, 3), ['contact-form-7 5.7 → 6.1', 'woocommerce 8.0.0 → 10.2.1', 'storefront 4.1.0 → 4.6.1']);
  assert.match(get('payments.policies').summary, /refund.*shipping/);
  assert.equal(get('payments.test-mode').status, 'info'); // local address counts as staging
  assert.equal(get('seo.content').status, 'pass');
  assert.ok(!JSON.stringify(shopReport).includes(FAKE.razorpayTest), 'test key must be masked');
});

test('test payment keys fail on a live domain', async () => {
  const html = `<script>var o={key:"${FAKE.razorpayTest}"}</script><a href="/cart/">Cart</a>`;
  const ctx = {
    host: 'shop.example.com',
    local: false,
    https: true,
    page: { url: 'https://shop.example.com/', text: html, headers: {} },
    doc: parseHTML(html),
    found: { collected: Promise.resolve({ files: [] }) },
    client: createClient(),
  };
  ctx.site = detectSite(ctx);
  const out = [];
  await payments.run(ctx, (r) => out.push(r));
  const t = out.find((r) => r.id === 'payments.test-mode');
  assert.equal(t.status, 'fail');
  assert.match(t.summary, /real customers cannot pay/);
});

// ---------- email & domain, with a fake DNS and a fake RDAP server ----------
const fail = (code) => Promise.reject(Object.assign(new Error(code), { code }));
const ZONE = {
  mx: { 'example.com': [{ exchange: 'aspmx.l.google.com', priority: 1 }] },
  txt: {
    'example.com': [['v=spf1 include:_spf.google.com +all']],
    '_dmarc.example.com': [['v=DMARC1; p=none; rua=mailto:x@example.com']],
    'google._domainkey.example.com': [['v=DKIM1; k=rsa; p=MIIBIjANBg']],
  },
  cname: { 'old.example.com': ['gone-app.azurewebsites.net'] },
  dead: new Set(['gone-app.azurewebsites.net']),
};
const fakeDns = {
  resolveMx: async (d) => ZONE.mx[d] || fail('ENODATA'),
  resolveTxt: async (d) => ZONE.txt[d] || fail('ENODATA'),
  resolveCaa: async () => fail('ENODATA'),
  resolveCname: async (d) => ZONE.cname[d] || fail('ENODATA'),
  resolve4: async (d) => (ZONE.dead.has(d) ? fail('ENOTFOUND') : ['192.0.2.1']),
};

test('email and domain checks read DNS and RDAP', async () => {
  const soon = new Date(Date.now() + 10 * 86400000).toISOString();
  const rdap = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/rdap+json' });
    res.end(JSON.stringify({ events: [{ eventAction: 'registration', eventDate: '2020-01-01T00:00:00Z' }, { eventAction: 'expiration', eventDate: soon }] }));
  });
  await new Promise((r) => rdap.listen(0, '127.0.0.1', r));
  const html = '<a href="https://old.example.com/blog">Old blog</a>';
  const ctx = {
    host: 'www.example.com',
    local: false,
    opts: { timeout: 5, rdapBase: `http://127.0.0.1:${rdap.address().port}/domain/` },
    page: { text: html },
    found: { js: [] },
    client: createClient({ timeout: 5000 }),
    dns: fakeDns,
  };
  const out = [];
  await domain.run(ctx, (r) => out.push(r));
  await new Promise((r) => rdap.close(r));
  const r = (id) => out.find((x) => x.id === id);

  assert.match(r('domain.mx').summary, /Google Workspace/);
  assert.equal(r('domain.spf').status, 'fail');
  assert.equal(r('domain.spf').level, 'high'); // +all
  assert.equal(r('domain.dmarc').status, 'fail');
  assert.equal(r('domain.dmarc').level, 'low'); // p=none
  assert.match(r('domain.dkim').summary, /selector: google/);
  assert.equal(r('domain.caa').status, 'fail');
  assert.equal(r('domain.expiry').status, 'fail');
  assert.equal(r('domain.expiry').level, 'high');
  const t = r('domain.takeover');
  assert.equal(t.status, 'fail');
  assert.equal(t.level, 'critical');
  assert.match(t.evidence[0], /old\.example\.com points to gone-app\.azurewebsites\.net/);
});

test('public DNS is used first, with the computer\'s resolver as a fallback', async () => {
  const fallback = { resolveTxt: async () => [['v=spf1 -all']], resolveMx: async () => fail('ENODATA') };
  assert.equal(makeResolver('system', fallback), fallback);
  // Nothing answers DNS on 127.0.0.1:9, so the lookup fails and falls back.
  const r = makeResolver('127.0.0.1:9', fallback, 300);
  assert.deepEqual(await r.resolveTxt('example.com'), [['v=spf1 -all']]);
  // "No such record" from the fallback is passed on, not hidden.
  await assert.rejects(r.resolveMx('example.com'), { code: 'ENODATA' });
});

test('known vulnerabilities come from OSV, with the fixed version', () => {
  const libs = shopReport.results.find((r) => r.id === 'code.libraries');
  assert.equal(libs.status, 'fail');
  assert.match(libs.summary, /checked 2 libraries against the OSV database/);
  assert.ok(libs.evidence.includes('jQuery 1.12.4: CVE-2020-11022 (fixed in 3.5.0)'));
  assert.ok(libs.evidence.includes('jQuery UI 1.12.1: CVE-2021-41184 (fixed in 1.13.0)'));
});

test('packages are read from CDN addresses', async () => {
  const { packagesFromUrls } = await import('../src/osv.js');
  const p = packagesFromUrls([
    'https://cdn.jsdelivr.net/npm/axios@1.6.0/dist/axios.min.js',
    'https://unpkg.com/@popperjs/core@2.11.8/dist/umd/popper.min.js',
    'https://cdnjs.cloudflare.com/ajax/libs/twitter-bootstrap/4.3.1/js/bootstrap.min.js',
    'https://ajax.googleapis.com/ajax/libs/angularjs/1.8.2/angular.min.js',
    'https://code.jquery.com/jquery-3.4.1.min.js',
  ]);
  assert.deepEqual(p.map((x) => `${x.name}@${x.version}`), ['axios@1.6.0', '@popperjs/core@2.11.8', 'bootstrap@4.3.1', 'angular@1.8.2', 'jquery@3.4.1']);
});
