import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { startDemo } from '../demo/server.js';
import { scan } from '../src/scan.js';
import { robotsRules, robotsAllowed, normalize, UNSAFE } from '../src/crawl.js';

test('robots.txt rules, link clean-up and unsafe links', () => {
  const rules = robotsRules('User-agent: Googlebot\nDisallow: /x\n\nUser-agent: *\nDisallow: /my-account/\nDisallow: /*?orderby=\nDisallow: /*.pdf$\nAllow: /\n');
  const blocked = (p) => !robotsAllowed(rules, p);
  assert.ok(blocked('/my-account/orders'));
  assert.ok(blocked('/shop/?orderby=price'));
  assert.ok(blocked('/files/menu.pdf'));
  assert.ok(!blocked('/x'));
  assert.ok(!blocked('/shop/'));
  assert.equal(normalize('https://a.com/p?utm_source=x&id=2#top'), 'https://a.com/p?id=2');
  for (const u of ['/wp-login.php?action=logout', '/?add-to-cart=12', '/account/delete', '/newsletter/unsubscribe?u=1']) assert.ok(UNSAFE.test(u), u);
  for (const u of ['/blog/how-to-remove-stains', '/refund-and-cancellation-policy/', '/products/deleted-scenes-dvd']) assert.ok(!UNSAFE.test(u), u);
});

let shop;
let report;
before(async () => {
  shop = await startDemo('shop');
  report = await scan(shop.url, { timeout: 5, wpApi: `${shop.url}/wpapi`, osvBase: `${shop.url}/osv` });
});
after(() => shop.close());
const get = (id) => report.results.find((r) => r.id === id);

test('the crawler reads the shop safely', () => {
  const paths = report.pages.map((p) => new URL(p.url).pathname);
  assert.ok(paths.includes('/shop/') && paths.includes('/product/blue-shirt/'));
  assert.ok(!paths.includes('/my-account/'), 'robots.txt blocks /my-account/');
  assert.ok(!paths.some((p) => p.includes('logout')), 'never opens logout');
  assert.ok(!report.pages.some((p) => p.url.includes('add-to-cart')), 'never opens add-to-cart');
  assert.deepEqual(get('pages.crawled').evidence, [
    '1 skipped because robots.txt blocks them',
    '2 skipped because they could change something (logout, delete, add to cart…)',
  ]);
});

test('All pages finds broken links, duplicates, noindex in the sitemap and sitemap errors', () => {
  assert.equal(get('pages.broken-links').status, 'fail');
  assert.ok(get('pages.broken-links').evidence.some((e) => e.startsWith('/old-offer/ (404)')));
  assert.equal(get('pages.external-links').status, 'fail');
  assert.match(get('pages.external-links').evidence[0], /partner-shop\.invalid/);
  assert.equal(get('pages.titles').status, 'fail');
  assert.equal(get('pages.descriptions').status, 'fail');
  assert.equal(get('pages.noindex').status, 'fail');
  assert.deepEqual(get('pages.noindex').evidence, ['/cart/']);
  assert.equal(get('pages.sitemap').status, 'fail');
  assert.match(get('pages.sitemap').evidence[0], /\/discontinued\/ \(404\)/);
  assert.match(get('pages.redirect-links').evidence[0], /\/about → \/about\//);
});

test('Speed finds the big image, blocking scripts and missing caching', () => {
  assert.equal(get('speed.images').status, 'fail');
  assert.match(get('speed.images').evidence[0], /1\.3 MB .*hero\.jpg/);
  assert.equal(get('speed.blocking').status, 'fail');
  assert.equal(get('speed.caching').status, 'fail');
  assert.equal(get('speed.server').status, 'pass');
});

test('--pages 0 checks only the home page', async () => {
  const r = await scan(shop.url, { timeout: 5, pages: 0, only: ['pages', 'speed'] });
  assert.equal(r.results.find((x) => x.id === 'pages.off').status, 'skip');
  assert.equal(r.pages.length, 0);
});

test('PageSpeed scores are read from the API (with --psi)', async () => {
  let calls = 0;
  const psi = http.createServer((req, res) => {
    calls++;
    const u = new URL(req.url, 'http://x');
    if (u.searchParams.get('key') !== 'test-key') {
      res.writeHead(429, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ error: { code: 429, message: "Quota exceeded for quota metric 'Queries'" } }));
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({
      lighthouseResult: {
        categories: { performance: { score: 0.72 } },
        audits: {
          'largest-contentful-paint': { displayValue: '3.1 s' },
          'total-blocking-time': { displayValue: '250 ms' },
          'cumulative-layout-shift': { displayValue: '0.04' },
        },
      },
      loadingExperience: {
        overall_category: 'AVERAGE',
        metrics: {
          LARGEST_CONTENTFUL_PAINT_MS: { percentile: 2900, category: 'AVERAGE' },
          INTERACTION_TO_NEXT_PAINT: { percentile: 180, category: 'FAST' },
          CUMULATIVE_LAYOUT_SHIFT_SCORE: { percentile: 5, category: 'FAST' },
        },
      },
    }));
  });
  await new Promise((r) => psi.listen(0, '127.0.0.1', r));
  const psiBase = `http://127.0.0.1:${psi.address().port}/runPagespeed`;
  const ok = await scan(shop.url, { timeout: 5, pages: 0, only: ['speed'], psi: true, psiKey: 'test-key', psiBase });
  const noKey = await scan(shop.url, { timeout: 5, pages: 0, only: ['speed'], psi: true, psiBase });
  await new Promise((r) => psi.close(r));
  const a = ok.results.find((x) => x.id === 'speed.pagespeed');
  assert.equal(a.status, 'fail');
  assert.match(a.summary, /Performance score 72\/100/);
  assert.ok(a.evidence.includes('Largest Contentful Paint: 3.1 s'));
  assert.match(a.evidence.at(-1), /LCP 2\.9 s \(AVERAGE\), INP 180 ms \(FAST\), CLS 0\.05 \(FAST\)/);
  const b = noKey.results.find((x) => x.id === 'speed.pagespeed');
  assert.equal(b.status, 'skip');
  assert.match(b.summary, /free PageSpeed quota is used up/);
  assert.equal(calls, 2);
});

test('images sized by CSS or Next.js do not count as unsized', async () => {
  const { sizedImage } = await import('../src/crawl.js');
  assert.deepEqual(
    [{ src: 'a' }, { width: '1', height: '2' }, { 'data-nimg': 'fill' }, { class: 'absolute inset-0 h-full w-full' }, { style: 'width:10px;height:5px' }, { class: 'rounded-lg' }].map(sizedImage),
    [false, true, true, true, true, false],
  );
});
