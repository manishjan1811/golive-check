import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseHTML, meta, links, htmlTag } from '../src/html.js';
import { baseDomain, sameSite, isLocalHost, mask, levelAtLeast, sortByLevel } from '../src/util.js';
import { findSecrets, decodeJwt } from '../src/checks/code.js';
import { parseCsp, parseCookie } from '../src/checks/security.js';
import { robotsBlocksAll } from '../src/checks/seo.js';
import { scriptMix } from '../src/checks/language.js';
import { formatHeaders, detectPlatform } from '../src/platform.js';
import { normalizeTarget, summarize } from '../src/scan.js';
import { FAKE } from '../demo/server.js';

// Fake keys are joined from parts so this file never holds a real-looking secret.
const fake = (...parts) => parts.join('');

test('HTML scanner reads tags, attributes, scripts, title and text', () => {
  const doc = parseHTML(`<!doctype html><html lang="ar" dir='rtl'><head>
    <title> Hello &amp; welcome </title>
    <meta name="description" content="A &quot;quoted&quot; text">
    <meta property="og:image" content="/x.png">
    <link rel="icon stylesheet" href="/a.css">
    <script src="/app.js" data-x="a>b"></script>
    <script>var a = "<div>not a tag</div>";</script>
    <!-- <script src="/commented.js"></script> -->
    </head><body><h1>Hi</h1><p>One <b>two</b></p><noscript>hidden</noscript></body></html>`);
  assert.equal(doc.title, 'Hello & welcome');
  assert.equal(meta(doc, 'description'), 'A "quoted" text');
  assert.equal(meta(doc, 'og:image'), '/x.png');
  assert.equal(links(doc, 'icon').length, 1);
  assert.equal(htmlTag(doc).attrs.dir, 'rtl');
  assert.deepEqual(doc.scripts.map((s) => s.attrs.src || 'inline'), ['/app.js', 'inline']);
  assert.equal(doc.scripts[0].attrs['data-x'], 'a>b');
  assert.equal(doc.text, 'Hi One two');
  assert.ok(!doc.tags.some((t) => t.name === 'div'), 'tags inside scripts are ignored');
});

test('domain helpers', () => {
  assert.equal(baseDomain('www.example.com'), 'example.com');
  assert.equal(baseDomain('shop.example.co.in'), 'example.co.in');
  assert.equal(baseDomain('127.0.0.1'), '127.0.0.1');
  assert.ok(sameSite('https://cdn.example.com/a.js', 'www.example.com'));
  assert.ok(!sameSite('https://www.googletagmanager.com/gtag.js', 'example.com'));
  assert.ok(isLocalHost('localhost') && isLocalHost('192.168.1.4') && isLocalHost('[::1]') && isLocalHost('app.test'));
  assert.ok(!isLocalHost('example.com'));
});

test('levels and sorting', () => {
  assert.ok(levelAtLeast('critical', 'high'));
  assert.ok(!levelAtLeast('medium', 'high'));
  assert.ok(!levelAtLeast('critical', 'none'));
  assert.deepEqual(sortByLevel([{ level: 'high' }, { level: 'critical' }, { level: 'high' }]).map((r) => r.level), ['critical', 'high', 'high']);
});

test('secrets are masked, never shown in full', () => {
  const key = fake('sk_', 'live_', 'A'.repeat(30));
  const m = mask(key);
  assert.ok(m.length < 20 && !m.includes('A'.repeat(10)));
});

test('finds real-looking secrets and skips public keys', () => {
  const stripe = fake('sk_', 'live_', 'x9'.repeat(14));
  const aws = fake('AKIA', 'IOSFODNN7EXAMPLE');
  const text = `a="${stripe}";b="${aws}";c="${FAKE.serviceRole}";d="${FAKE.anon}";`;
  const ids = findSecrets(text).map((f) => f.rule.id).sort();
  assert.deepEqual(ids, ['aws', 'stripe', 'supabase-service-role']);
  assert.equal(decodeJwt(FAKE.anon).role, 'anon');
});

test('Google keys: Firebase config is fine, a lone key is flagged low, Gemini is high', () => {
  const g = fake('AIza', 'S'.repeat(35));
  assert.equal(findSecrets(`const firebaseConfig={apiKey:"${g}",authDomain:"x.firebaseapp.com"}`).length, 0);
  assert.equal(findSecrets(`const k="${g}"`)[0].rule.level, 'low');
  assert.equal(findSecrets(`fetch("https://generativelanguage.googleapis.com/v1?key=${g}")`)[0].rule.id, 'gemini');
});

test('CSP, cookie and robots parsing', () => {
  const d = parseCsp("default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'");
  assert.deepEqual(d['script-src'], ["'self'", "'unsafe-inline'"]);
  const c = parseCookie('sid=abc; Path=/; HttpOnly; SameSite=Lax');
  assert.equal(c.name, 'sid');
  assert.ok(c.attrs.httponly && c.attrs.samesite === 'Lax' && !c.attrs.secure);
  assert.ok(robotsBlocksAll('User-agent: *\nDisallow: /\n'));
  assert.ok(!robotsBlocksAll('User-agent: *\nDisallow:\n'));
  assert.ok(!robotsBlocksAll('User-agent: BadBot\nDisallow: /\n\nUser-agent: *\nAllow: /\n'));
  assert.ok(robotsBlocksAll('User-agent: Googlebot\nUser-agent: Bingbot\nDisallow: /\n'));
});

test('script detection for language checks', () => {
  assert.ok(scriptMix('مرحبا بكم في متجرنا').share.Arabic > 0.9);
  assert.ok(scriptMix('नमस्ते दुनिया').share.Devanagari > 0.9);
  assert.ok(scriptMix('Aap kaise ho').share.Latin > 0.9);
});

test('platform detection and header formats', () => {
  assert.equal(detectPlatform({ headers: { 'x-vercel-id': 'bom1::x' } }), 'vercel');
  assert.equal(detectPlatform({ headers: { server: 'LiteSpeed' } }), 'apache');
  assert.equal(detectPlatform({ headers: { server: 'GitHub.com' } }), 'github-pages');
  assert.equal(detectPlatform({ headers: {} }), 'generic');
  const h = [['X-Frame-Options', 'SAMEORIGIN']];
  assert.deepEqual(JSON.parse(formatHeaders('vercel', h).text).headers[0].headers, [{ key: 'X-Frame-Options', value: 'SAMEORIGIN' }]);
  assert.match(formatHeaders('netlify', h).text, /^\/\*\n {2}X-Frame-Options: SAMEORIGIN$/);
  assert.match(formatHeaders('apache', h).text, /Header always set X-Frame-Options "SAMEORIGIN"/);
  assert.match(formatHeaders('nginx', h).text, /add_header X-Frame-Options "SAMEORIGIN" always;/);
});

test('target addresses', () => {
  assert.deepEqual(normalizeTarget('example.com'), { url: 'https://example.com/', explicit: false });
  assert.equal(normalizeTarget('http://localhost:3000/a#b').url, 'http://localhost:3000/a');
  assert.throws(() => normalizeTarget('ftp://example.com'));
  assert.throws(() => normalizeTarget(''));
});

test('score cannot look good while a must-fix item is open', () => {
  const pass = Array.from({ length: 30 }, () => ({ status: 'pass', level: 'medium' }));
  const s = summarize([...pass, { status: 'fail', level: 'critical' }]);
  assert.ok(s.score <= 49);
  assert.equal(s.verdict.key, 'not-ready');
  assert.equal(summarize(pass).verdict.key, 'ready');
  assert.equal(summarize([...pass, { status: 'fail', level: 'medium' }]).verdict.key, 'almost');
});
