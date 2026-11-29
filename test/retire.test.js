// Library detection with retire.js patterns (data/retire-extractors.json).
// The fixtures are short, hand-written copies of the real banners and minified code shapes.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { scan } from '../src/scan.js';
import { detectLibraries, endOfLife, longestLiteral, retireLibraries, cleanVersion } from '../src/retire.js';

const data = JSON.parse(readFileSync(new URL('../data/retire-extractors.json', import.meta.url), 'utf8'));
const pick = (found) => found.map((f) => `${f.name} ${f.version} ${f.how}`);

const JQUERY = '/*! jQuery v3.4.1 | (c) JS Foundation and other contributors | jquery.org/license */\n!function(e,t){"use strict";"object"==typeof module}(this,function(C,e){var t=[];return C});';
const VUE3 = '/**\n* vue v3.2.47\n* (c) 2018-present Yuxi (Evan) You and Vue contributors\n* @license MIT\n**/\nvar Vue=function(e){"use strict";return e}({});';
const DOMPURIFY = '/*! @license DOMPurify 2.3.3 | (c) Cure53 and other contributors | Released under the Apache license 2.0 and Mozilla Public License 2.0 | github.com/cure53/DOMPurify/blob/2.3.3/LICENSE */\n!function(e,t){e.DOMPurify=t()}(this,function(){});';
const AXIOS = '/*! Axios v1.6.0 Copyright (c) 2023 Matt Zabriskie and contributors */\n"use strict";function e(e,t){return function(){return e.apply(t,arguments)}}';

test('the data file: retire.js commit, licence, and every pattern compiles', () => {
  assert.match(data.commit, /^[0-9a-f]{40}$/);
  assert.equal(data.license, 'Apache-2.0');
  assert.equal(data.copyright, 'Copyright 2018 Erlend Oftedal');
  const libs = retireLibraries();
  assert.equal(libs.length, Object.keys(data.libraries).length);
  const raw = Object.values(data.libraries).reduce((n, l) => n + (l.filecontent || []).length + (l.filecontentreplace || []).length, 0);
  assert.equal(libs.reduce((n, l) => n + l.content.length + l.replace.length, 0), raw, 'no pattern was dropped');
  assert.ok(libs.find((l) => l.name === 'vue').npm === 'vue', 'our own npm names fill the gaps');
});

test('version banners: jQuery, Vue 3, DOMPurify, axios', () => {
  assert.deepEqual(pick(detectLibraries({ url: 'https://shop.example/js/app.js', text: JQUERY })), ['jquery 3.4.1 banner']);
  assert.deepEqual(pick(detectLibraries({ url: 'https://shop.example/js/app.js', text: VUE3 })), ['vue 3.2.47 banner']);
  assert.deepEqual(pick(detectLibraries({ url: 'https://shop.example/js/app.js', text: DOMPURIFY })), ['DOMPurify 2.3.3 banner']);
  assert.deepEqual(pick(detectLibraries({ url: 'https://shop.example/js/app.js', text: AXIOS })), ['axios 1.6.0 banner']);
  const bundle = [JQUERY, VUE3, AXIOS].join('\n');
  assert.deepEqual(pick(detectLibraries({ url: 'https://shop.example/assets/index-4f2a.js', text: bundle })).sort(), ['axios 1.6.0 banner', 'jquery 3.4.1 banner', 'vue 3.2.47 banner'], 'several libraries in one bundle');
});

test('code shapes without a banner are "probable"', () => {
  const found = detectLibraries({ url: 'https://shop.example/a.js', text: 'var x={};x.sanitize=function(){};DOMPurify.version="2.0.8";x.removed=[];' });
  assert.deepEqual(found.map((f) => [f.name, f.version, f.probable]), [['DOMPurify', '2.0.8', true]]);
  const rd = detectLibraries({ url: 'https://shop.example/a.js', text: 'sa={findFiberByHostInstance:ai,bundleType:0,version:"18.3.1",rendererPackageName:"react-dom"}' });
  assert.deepEqual(rd.map((f) => [f.name, f.version, f.probable]), [['react-dom', '18.3.1', true]]);
});

test('script addresses and file names; bundler hashes are not versions', () => {
  assert.deepEqual(pick(detectLibraries({ url: 'https://cdn.jsdelivr.net/npm/vue@3.2.0/dist/vue.js' })), ['vue 3.2.0 address']);
  assert.deepEqual(pick(detectLibraries({ url: 'https://shop.example/js/jquery-1.12.4.min.js' })), ['jquery 1.12.4 file name']);
  assert.deepEqual(detectLibraries({ url: 'https://shop.example/assets/vue-0a1b2c3d4e.js' }), []);
  assert.equal(cleanVersion('3.4.1.min'), '3.4.1');
  assert.equal(cleanVersion('8f0c1d2e9a'), null);
  assert.deepEqual(pick(detectLibraries({ url: 'https://shop.example/js/app.js', text: '{"dependencies":{"jquery":"^3.6.0"}}' })), [], 'a version range is not a version');
});

test('end of life is a separate note, with the exceptions retire.js lists', () => {
  assert.match(endOfLife('jquery', '1.12.4'), /End-of-Life/);
  assert.equal(endOfLife('jquery', '1.12.4-aem'), null, 'excluded build');
  assert.equal(endOfLife('jquery', '3.7.1'), null);
  assert.match(endOfLife('bootstrap', '3.4.1'), /end-of-life/);
  assert.match(endOfLife('angularjs', '1.8.3'), /End-of-Life/);
});

test('safe on huge files and wide patterns (no runaway regex)', () => {
  const pick1 = (text) => detectLibraries({ url: 'x', text });
  const t = Date.now();
  pick1(`"1.0.0"${'a'.repeat(2_000_000)}Vue compiler`);
  pick1(`=${'"9.9.9",'.repeat(50_000)}.prototype={jquery:`);
  assert.ok(Date.now() - t < 3000, `took ${Date.now() - t} ms`);
  assert.deepEqual(pick1(`${JQUERY}${' '.repeat(3_100_000)}`), [], 'files over 3 MB are skipped');
  assert.equal(longestLiteral('/\\*!? jQuery v(V)'), ' jQuery v');
  assert.equal(longestLiteral('=\\"(V)\\",.{50,300}(.)\\.fn=(\\2)\\.prototype=\\{jquery:'), '.prototype={jquery:');
  assert.equal(longestLiteral('(?:Lo-Dash|lodash) v(V)'), ' v');
  assert.equal(longestLiteral('a|b'), '');
});

// ---------- in a scan, with a local stand-in for osv.dev ----------
function server(handler) {
  return new Promise((resolve) => {
    const s = http.createServer(handler);
    s.listen(0, '127.0.0.1', () => resolve({ url: `http://127.0.0.1:${s.address().port}`, close: () => new Promise((r) => s.close(r)) }));
  });
}

test('in a scan: CVEs from OSV for retire matches, "probable" and "end of life" labels', async () => {
  const vendor = [DOMPURIFY, '/*! Bootstrap v3.4.1 (https://getbootstrap.com/) */\n+function(t){"use strict"}(jQuery);'].join('\n');
  const app = 'var X={};X.v="0";DOMPurify.version="2.0.8";'; // a second, older copy with no banner
  const asked = [];
  const s = await server((req, res) => {
    const path = new URL(req.url, 'http://x').pathname;
    if (path === '/osv/v1/querybatch') {
      let body = '';
      req.on('data', (c) => (body += c));
      return req.on('end', () => {
        const q = JSON.parse(body).queries;
        asked.push(...q.map((x) => `${x.package.name}@${x.version}`));
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ results: q.map((x) => (x.package.name === 'dompurify' ? { vulns: [{ id: 'GHSA-demo-dompurify' }] } : {})) }));
      });
    }
    if (path === '/osv/v1/vulns/GHSA-demo-dompurify') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ id: 'GHSA-demo-dompurify', aliases: ['CVE-2024-45801'], summary: 'DOMPurify bypass', database_specific: { severity: 'HIGH' }, affected: [{ package: { name: 'dompurify', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '2.5.4' }] }] }] }));
    }
    if (path === '/assets/vendor.js' || path === '/assets/app.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' });
      return res.end(path === '/assets/app.js' ? app : vendor);
    }
    res.writeHead(path === '/' ? 200 : 404, { 'content-type': 'text/html' });
    return res.end('<!doctype html><html lang="en"><head><title>Shop</title><script src="/assets/vendor.js"></script><script src="/assets/app.js"></script></head><body><h1>Shop</h1></body></html>');
  });
  try {
    const r = await scan(s.url, { timeout: 5, pages: 0, only: ['code'], osvBase: `${s.url}/osv` });
    const libs = r.results.find((x) => x.id === 'code.libraries');
    assert.equal(libs.status, 'fail');
    assert.ok(asked.includes('dompurify@2.3.3') && asked.includes('dompurify@2.0.8') && asked.includes('bootstrap@3.4.1'));
    assert.ok(libs.evidence.includes('DOMPurify 2.3.3: CVE-2024-45801 (fixed in 2.5.4)'));
    assert.ok(libs.evidence.includes('DOMPurify 2.0.8: CVE-2024-45801 (fixed in 2.5.4) (probable: matched in the code, no version banner)'));
    assert.ok(libs.evidence.some((e) => e.startsWith('bootstrap 3.4.1: end of life, no more security fixes')), 'end of life, not a CVE');
    assert.equal(libs.level, 'high', 'the banner match is sure, so its severity counts in full');
  } finally {
    await s.close();
  }
});
