import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { compareReports } from '../src/compare.js';
import { staticA11y } from '../src/checks/a11y.js';
import { renderHtml } from '../src/report/html.js';
import { scan } from '../src/scan.js';
import { findChrome, browserSupported, htmlToPdf } from '../src/browser.js';

const fakeReport = (url, results, score) => ({ url, host: new URL(url).host, startedAt: '2026-11-01T10:00:00Z', score, results, groups: [], counts: {}, verdict: {}, platform: {}, version: 'x' });

test('compare: fixed, new and still-open problems', () => {
  const before = fakeReport('https://shop.example/', [
    { id: 'files.env', group: 'files', status: 'fail', level: 'critical', title: '.env', summary: 'public' },
    { id: 'seo.title', group: 'seo', status: 'fail', level: 'medium', title: 'Title', summary: 'missing' },
    { id: 'security.hsts', group: 'security', status: 'pass', level: 'medium', title: 'HSTS', summary: 'ok' },
  ], 40);
  const after = fakeReport('https://shop.example/', [
    { id: 'files.probes', group: 'files', status: 'pass', level: 'critical', title: 'Private files', summary: 'ok' },
    { id: 'seo.title', group: 'seo', status: 'fail', level: 'medium', title: 'Title', summary: 'still missing' },
    { id: 'security.hsts', group: 'security', status: 'fail', level: 'medium', title: 'HSTS', summary: 'gone' },
  ], 55);
  const c = compareReports(before, after);
  assert.equal(c.sameSite, true);
  assert.deepEqual(c.score, { from: 40, to: 55 });
  assert.deepEqual(c.fixed.map((r) => r.id), ['files.env']);
  assert.deepEqual(c.added.map((r) => r.id), ['security.hsts']);
  assert.deepEqual(c.still.map((r) => r.id), ['seo.title']);
  assert.equal(compareReports(fakeReport('https://staging.shop.example/', [], 1), after).sameSite, false);
});

test('accessibility from the HTML alone', () => {
  const a = staticA11y(`
    <label for="name">Name</label><input id="name" name="name">
    <label>Email <input name="email" type="email"></label>
    <input name="phone" placeholder="Phone">
    <input type="hidden" name="csrf"><input type="submit" value="Send">
    <button aria-label="Open menu"><svg></svg></button>
    <button class="icon"><svg></svg></button>
    <a href="/cart"><img src="cart.svg" alt="Cart"></a>
    <a href="https://x.com/acme"><i class="icon-x"></i></a>`);
  assert.deepEqual(a.unlabeled, ['input[name=phone] (placeholder only: "Phone")']);
  assert.deepEqual(a.unnamedButtons, ['button.icon']);
  assert.deepEqual(a.unnamedLinks, ['link → https://x.com/acme']);
});

test('white-label report: logo, colour, client name, no credit', () => {
  const report = fakeReport('https://shop.example/', [], 90);
  Object.assign(report, { counts: { must: 0, should: 0, nice: 0, passed: 1 }, verdict: { key: 'ready', text: 'Ready', detail: 'ok' }, platform: { id: 'generic', name: 'x' }, requests: 1, durationMs: 10, groups: [] });
  const logo = `data:image/svg+xml;base64,${Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"/>').toString('base64')}`;
  const html = renderHtml(report, { preparedFor: 'Jaipur Cotton', brand: { name: 'Acme Web', logo, color: '#0a66c2', url: 'https://acme.example' }, credit: false });
  assert.ok(html.includes('--accent:#0a66c2'));
  assert.ok(html.includes(`src="${logo}"`));
  assert.ok(html.includes('Prepared for Jaipur Cotton'));
  assert.ok(html.includes('Prepared by Acme Web'));
  assert.ok(!html.includes('Made with'));
  assert.ok(!html.includes('GoLive Check · shop'), 'title uses the agency name');
  const unsafe = renderHtml(report, { brand: { logo: 'javascript:alert(1)', color: 'red;}body{display:none', url: 'javascript:x' } });
  assert.ok(!unsafe.includes('javascript:'));
  assert.ok(!unsafe.includes('body{display:none'));
});

// ---------- real browser (skipped when Chrome or WebSocket is missing) ----------
const chrome = findChrome();
const canBrowse = !!chrome && browserSupported();

const PAGE = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Browser test page</title>
<script src="/missing.js"></script>
<script>document.cookie = "_ga=GA1.1.123.456; path=/"; setTimeout(function () { null.boom(); }, 10);</script>
</head><body style="margin:0;background:#fff">
<h1>Test</h1>
<p style="color:#cfcfcf">Light grey text that is hard to read</p>
<div style="width:900px;height:20px">Too wide</div>
<form><input name="email"></form>
<button class="menu"><svg width="10" height="10"></svg></button>
</body></html>`;

test('browser mode: errors, missing files, cookies, layout, labels and contrast', { skip: !canBrowse && 'no Chrome or no WebSocket' }, async () => {
  const server = http.createServer((req, res) => {
    if (req.url === '/') {
      res.writeHead(200, { 'content-type': 'text/html' });
      return res.end(PAGE);
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${server.address().port}/`;
  try {
    const r = await scan(url, { timeout: 10, pages: 0, browser: true, only: ['browser', 'a11y'] });
    const get = (id) => r.results.find((x) => x.id === id);
    assert.equal(get('browser.errors').status, 'fail');
    assert.match(get('browser.errors').evidence.join(' '), /boom|null/);
    assert.equal(get('browser.resources').status, 'fail');
    assert.match(get('browser.resources').evidence[0], /404: script \/missing\.js/);
    assert.equal(get('browser.cookies').status, 'fail');
    assert.ok(get('browser.cookies').evidence.some((x) => x.startsWith('_ga ')));
    assert.equal(get('browser.mobile-layout').status, 'fail');
    assert.equal(get('a11y.labels').status, 'fail');
    assert.match(get('a11y.labels').summary, /after JavaScript runs/);
    assert.equal(get('a11y.names').status, 'fail');
    assert.equal(get('a11y.contrast').status, 'fail');
    assert.match(get('a11y.contrast').evidence[0], /Light grey text/);
    assert.match(r.screenshot, /^data:image\/jpeg;base64,/);
  } finally {
    await new Promise((res) => server.close(res));
  }
});

test('PDF export', { skip: !canBrowse && 'no Chrome or no WebSocket' }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'golive-pdf-'));
  try {
    writeFileSync(join(dir, 'r.html'), '<!doctype html><h1>Report</h1><details><summary>More</summary>Hidden part</details>');
    await htmlToPdf(chrome, join(dir, 'r.html'), join(dir, 'r.pdf'));
    assert.equal(readFileSync(join(dir, 'r.pdf')).subarray(0, 5).toString(), '%PDF-');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('browser mode never passes a page Chrome could not open', { skip: !canBrowse && 'no Chrome or no WebSocket' }, async () => {
  // This server answers GoLive Check's own requests but drops Chrome's, like a site that blocks headless browsers.
  const server = http.createServer((req, res) => {
    if (/Chrome/.test(req.headers['user-agent'] || '')) return req.socket.destroy();
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end(`<!doctype html><html lang="en"><head><title>Blocks Chrome</title><meta name="viewport" content="width=device-width, initial-scale=1"></head><body><h1>Hello</h1><p>${'Some words here. '.repeat(20)}</p></body></html>`);
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const r = await scan(`http://127.0.0.1:${server.address().port}/`, { timeout: 10, pages: 0, browser: true, only: ['browser', 'a11y'] });
    const skip = r.results.find((x) => x.id === 'browser.skip');
    assert.equal(skip?.status, 'skip');
    assert.match(skip.summary, /Chrome could not open the page/);
    assert.ok(!r.results.some((x) => x.group === 'browser' && x.status === 'pass'), 'no browser check may pass');
    assert.match(r.results.find((x) => x.id === 'a11y.labels').summary, /in the HTML/);
  } finally {
    await new Promise((res) => server.close(res));
  }
});
