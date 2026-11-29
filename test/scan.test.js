import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startDemo, FAKE } from '../demo/server.js';
import { scan } from '../src/scan.js';
import { renderHtml } from '../src/report/html.js';
import { renderMarkdown } from '../src/report/markdown.js';
import { renderTerminal } from '../src/report/terminal.js';

let bad;
let good;
let badReport;
let goodReport;

before(async () => {
  bad = await startDemo('bad');
  good = await startDemo('good');
  badReport = await scan(bad.url, { timeout: 5 });
  goodReport = await scan(good.url, { timeout: 5 });
});
after(async () => {
  await bad.close();
  await good.close();
});

const byId = (report, id) => report.results.find((r) => r.id === id);
const failed = (report) => report.results.filter((r) => r.status === 'fail').map((r) => r.id);

test('the bad demo site fails the checks it should', () => {
  const f = failed(badReport);
  for (const id of [
    'security.cors',
    'security.csp',
    'security.frames',
    'security.cookies',
    'security.versions',
    'code.secret.stripe',
    'code.secret.supabase-service-role',
    'code.env',
    'code.sourcemaps',
    'files.env',
    'files.git-HEAD',
    'files.listing',
    'files.paths',
    'doors.default-login',
    'api.database',
    'seo.noindex',
    'seo.robots',
    'seo.canonical',
    'seo.title',
    'seo.description',
    'seo.viewport',
    'seo.404',
    'seo.placeholder',
    'seo.schema',
    'privacy.policy',
    'privacy.consent',
    'privacy.youtube',
    'language.rtl',
  ]) {
    assert.ok(f.includes(id), `expected ${id} to fail`);
  }
  assert.equal(badReport.verdict.key, 'not-ready');
  assert.ok(badReport.score < 40);
  assert.equal(byId(badReport, 'https.local').status, 'skip');
});

test('the bad demo site finds the Supabase project and its tables', () => {
  const pk = byId(badReport, 'code.public-keys');
  assert.equal(pk.status, 'info');
  assert.ok(pk.evidence.some((e) => e.includes(`${FAKE.ref}.supabase.co`)));
});

test('the good demo site passes everything', () => {
  assert.deepEqual(failed(goodReport), []);
  assert.equal(goodReport.score, 100);
  assert.equal(goodReport.verdict.key, 'ready');
  assert.equal(byId(goodReport, 'privacy.dpdp').status, 'pass');
  assert.equal(goodReport.headerFix, null);
});

test('a header fix is built for missing headers, with a CSP from the real page', () => {
  const hf = badReport.headerFix;
  assert.equal(hf.platform, 'nginx');
  assert.ok(hf.headers.includes('Content-Security-Policy-Report-Only'));
  assert.match(hf.text, /add_header Content-Security-Policy-Report-Only "default-src 'self'; script-src 'self' https:\/\/www\.googletagmanager\.com/);
  assert.match(hf.text, /connect-src [^"]*https:\/\/demoprojectref000000\.supabase\.co/);
});

test('reports never contain a full secret', () => {
  const outputs = [
    JSON.stringify(badReport),
    renderHtml(badReport, { preparedBy: 'Test' }),
    renderMarkdown(badReport),
    renderTerminal(badReport, { color: false }),
  ];
  for (const out of outputs) {
    assert.ok(!out.includes(FAKE.stripe), 'Stripe key leaked into a report');
    assert.ok(!out.includes(FAKE.serviceRole), 'service_role key leaked into a report');
  }
});

test('the HTML report escapes page content', () => {
  const tricky = structuredClone(badReport);
  tricky.results[0].summary = '<img src=x onerror=alert(1)>';
  tricky.results[0].learn = 'javascript:alert(1)';
  const html = renderHtml(tricky);
  assert.ok(!html.includes('<img src=x'));
  assert.ok(!html.includes('javascript:alert'));
});
