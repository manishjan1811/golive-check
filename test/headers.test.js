// Header, cookie and CSP rules (1.5.0), and the passive rules on answers we already have:
// password hashes, debug headers, pages sent with a redirect, hijacked CDNs, GraphQL with GET.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { startDemo, FAKE } from '../demo/server.js';
import { scan } from '../src/scan.js';
import { parseCspPolicies, gradeCsp, referrerPolicy, parseHsts, parseCookie, deletesCookie, cookieIssues, describeDebugHeader } from '../src/checks/security.js';
import { HIJACKED_CDN } from '../src/checks/code.js';
import { findHashes } from '../src/checks/apis.js';
import { pageWithRedirect } from '../src/checks/doors.js';

const grade = (header, metaTag) => gradeCsp([...parseCspPolicies(header), ...parseCspPolicies(metaTag, { meta: true })]);

// ---------- CSP ----------
test('CSP: two policies, duplicates, empty lists and meta-only directives', () => {
  assert.equal(parseCspPolicies("script-src 'self', img-src 'self'").length, 2, 'a comma separates two policies');
  assert.deepEqual(parseCspPolicies("img-src; script-src 'self'")[0].directives['img-src'], ["'none'"], "an empty source list is 'none'");
  assert.deepEqual(parseCspPolicies("default-src 'self'; script-src 'self'; script-src *; report-uri /a; report-uri /b")[0].duplicates, ['script-src'], 'report-uri may repeat');
  const m = parseCspPolicies("default-src 'self'; frame-ancestors 'none'; report-uri /r; sandbox", { meta: true })[0].directives;
  assert.deepEqual(Object.keys(m), ['default-src'], 'a meta CSP ignores frame-ancestors, report-uri and sandbox');
  assert.deepEqual(grade("default-src 'self'; script-src 'self'; script-src *").weak, ['script-src is set twice in one policy, which makes the policy invalid']);
});

test('CSP: script-src falls back to default-src, then to anything', () => {
  assert.deepEqual(grade("img-src 'self'").weak, ['it has no script-src or default-src, so any script can run']);
  assert.deepEqual(grade("default-src 'self'; object-src 'none'").weak, []);
  assert.deepEqual(grade("default-src *; object-src 'none'").weak, ['script-src allows scripts from any website']);
});

test('CSP: unsafe sources, and what a nonce, a hash or strict-dynamic cancel', () => {
  for (const src of ['*', 'http:', 'https:', 'data:']) assert.ok(grade(`script-src ${src}; object-src 'none'`).weak.includes('script-src allows scripts from any website'), src);
  assert.ok(grade("script-src 'self' 'unsafe-inline'; object-src 'none'").weak.includes("script-src allows 'unsafe-inline'"));
  assert.deepEqual(grade("script-src 'self' 'unsafe-inline' 'nonce-r4nd0m'; object-src 'none'").weak, [], "a nonce cancels 'unsafe-inline'");
  assert.deepEqual(grade("script-src 'unsafe-inline' 'sha256-abc='; object-src 'none'").weak, [], "so does a hash");
  assert.deepEqual(grade("script-src 'nonce-r4nd0m' 'strict-dynamic' https: 'self'; object-src 'none'").weak, [], 'strict-dynamic with a nonce ignores https: and self');
  assert.ok(grade("script-src 'strict-dynamic' https:; object-src 'none'").weak.includes('script-src allows scripts from any website'), 'strict-dynamic needs a nonce or hash');
});

test('CSP: every policy is enforced, so a weakness counts only if every policy has it', () => {
  assert.deepEqual(grade("script-src *; object-src 'none', script-src 'self'").weak, []);
  assert.deepEqual(grade("script-src *; object-src 'none'", "script-src 'self'").weak, [], 'a header and a meta policy together');
  assert.ok(grade("script-src * ; object-src 'none', script-src https:").weak.includes('script-src allows scripts from any website'));
});

test('CSP: object-src (falls back to default-src) is graded; base-uri and form-action are tips', () => {
  assert.ok(grade("script-src 'self'").weak.some((w) => w.startsWith('object-src')));
  assert.deepEqual(grade("default-src 'self'").weak, []);
  const { notes } = grade("default-src 'self'");
  assert.equal(notes.length, 2, 'base-uri and form-action do not fall back to default-src');
  assert.deepEqual(grade("default-src 'self'; base-uri 'none'; form-action 'self'").notes, []);
});

// ---------- Referrer-Policy, HSTS ----------
test('Referrer-Policy: the last valid value wins, header and meta together', () => {
  assert.equal(referrerPolicy('no-referrer, unsafe-url'), 'unsafe-url');
  assert.equal(referrerPolicy('unsafe-url, made-up-value'), 'unsafe-url', 'unknown values are skipped');
  assert.equal(referrerPolicy('strict-origin-when-cross-origin', 'unsafe-url'), 'unsafe-url', 'the meta tag comes last');
  assert.equal(referrerPolicy('made-up-value'), null);
});

test('HSTS sent twice is invalid', () => {
  assert.deepEqual(parseHsts('max-age=31536000; includeSubDomains'), { age: 31536000, twice: false });
  assert.deepEqual(parseHsts('max-age=31536000, max-age=0'), { age: 31536000, twice: true });
});

// ---------- cookies ----------
test('cookies: deleted ones are skipped, broken settings are named', () => {
  assert.ok(deletesCookie(parseCookie('sid=; Max-Age=0; Path=/')));
  assert.ok(deletesCookie(parseCookie('sid=x; Expires=Thu, 01 Jan 1970 00:00:00 GMT')));
  assert.ok(!deletesCookie(parseCookie('sid=x; Max-Age=3600')));
  const issues = (line, opts = { host: 'shop.example.com', https: true }) => cookieIssues(parseCookie(line), opts).issues;
  assert.deepEqual(issues('pref=1; Secure; SameSite=Relaxed'), ['SameSite=Relaxed is not a valid value (use Lax, Strict or None)']);
  assert.ok(issues('sid=1; HttpOnly; SameSite=None', { host: 'shop.example.com', https: false }).includes('SameSite=None without Secure, so browsers reject the cookie'));
  assert.ok(cookieIssues(parseCookie('sid=1; HttpOnly; SameSite=None'), { https: false }).serious);
  assert.deepEqual(issues('__Host-sid=1; Secure; HttpOnly; SameSite=Lax; Path=/app'), ['a __Host- cookie needs Secure, Path=/ and no Domain, so browsers reject it']);
  assert.deepEqual(issues('__Secure-id=1; HttpOnly; SameSite=Lax'), ['no Secure', 'a __Secure- cookie needs Secure, so browsers reject it']);
  assert.deepEqual(issues('pref=1; Secure; SameSite=Lax; Domain=.example.com'), ['Domain=example.com also sends it to every other subdomain of example.com']);
  assert.deepEqual(issues('pref=1; Secure; SameSite=Lax; Domain=shop.example.com'), [], 'its own host is fine');
  assert.deepEqual(issues('__Host-sid=1; Secure; HttpOnly; SameSite=Strict; Path=/'), []);
  assert.ok(!cookieIssues(parseCookie('AWSALB=x; Path=/'), { https: true }).serious, 'load balancer cookie');
});

// ---------- passive rules: small pieces ----------
test('hijacked CDNs from the polyfill.io group', () => {
  for (const h of ['cdn.polyfill.io', 'cdn.bootcdn.net', 'cdn.bootcss.com', 'cdn.staticfile.net', 'cdn.staticfile.org', 'unionadjs.com', 'xhsbpza.com', 'union.macoms.la', 'newcrbpc.com']) assert.ok(HIJACKED_CDN.test(h), h);
  for (const h of ['cdnjs.cloudflare.com', 'cdn.jsdelivr.net', 'mypolyfill.io.example.com', 'staticfile.org.example.com']) assert.ok(!HIJACKED_CDN.test(h), h);
});

test('password hashes: standard formats only', () => {
  const j = (...p) => p.join('');
  const text = JSON.stringify({ a: j('$2b$12$', 'a'.repeat(53)), b: j('$6$salt$', 'b'.repeat(86)), c: j('$1$abcdefgh$', 'c'.repeat(22)), d: j('$argon2id$v=19$m=65536,t=3,p=4$', 'c2FsdHNhbHQ', '$', 'aGFzaGhhc2hoYXNoaGFzaA') });
  assert.deepEqual(findHashes(text).map((h) => h.kind), ['bcrypt', 'SHA-512 crypt', 'MD5 crypt', 'Argon2']);
  assert.deepEqual(findHashes('{"price":"$2.50","note":"$1$ off","total":"$100"}'), []);
  assert.equal(findHashes(j('{"h":"$2y$10$', 'a\\/'.repeat(26), 'a"}')).length, 1, 'JSON may write / as \\/');
});

test('debug headers: ChromeLogger logs are decoded, with secrets masked', () => {
  const key = ['sk', 'live', 'DEMO0000000000000000000000'].join('_');
  const logs = Buffer.from(JSON.stringify({ version: '4.0', columns: ['log', 'backtrace', 'type'], rows: [[[`stripe key ${key}`], '/var/www/a.php : 3', ''], [['second'], '', '']] })).toString('base64');
  const d = describeDebugHeader('x-chromelogger-data', logs);
  assert.match(d, /^2 log rows, first: /);
  assert.ok(!d.includes(key) && d.includes('sk_live_DE'), 'the key is masked');
  assert.equal(describeDebugHeader('x-chromephp-data', 'not base64 json'), 'present (not readable)');
});

test('a page sent along with a redirect, but not the usual small redirect pages', () => {
  const r = (text, status = 302) => ({ url: 'http://h.test/admin/', status, location: 'http://h.test/login', text });
  assert.ok(pageWithRedirect(r('<h1>Admin</h1><table><tr><td>42 orders</td></tr></table><a href="/admin/orders">Orders</a><a href="/admin/users">Users</a>')));
  const stubs = [
    '<html><head><title>302 Found</title></head><body><h1>Found</h1><p>The document has moved <a href="http://h.test/login">here</a>.</p><hr><address>Apache/2.4.41 (Ubuntu) Server at a-really-long-hostname-for-testing-purposes.example.com Port 80</address></body></html>',
    '<head><title>Object moved</title></head><body><h1>Object Moved</h1>This object may be found <a HREF="http://h.test/login">here</a>.</body>',
    'Found. Redirecting to /login',
    '<html><body>You are being <a href="http://h.test/login">redirected</a>.</body></html>',
    '<!DOCTYPE html><html><head><meta http-equiv="refresh" content="0;url=\'http://h.test/login\'" /><title>Redirecting to http://h.test/login</title></head><body>Redirecting to <a href="http://h.test/login">http://h.test/login</a>.</body></html>',
  ];
  for (const s of stubs) assert.equal(pageWithRedirect(r(s)), null, s.slice(0, 40));
  assert.equal(pageWithRedirect(r('<form><input name=a></form>', 304)), null, '304 is not a redirect');
});

// ---------- on the demo sites ----------
let bad;
let good;
let badReport;
let goodReport;
before(async () => {
  bad = await startDemo('bad');
  good = await startDemo('good');
  badReport = await scan(bad.url, { timeout: 5, pages: 2 });
  goodReport = await scan(good.url, { timeout: 5, pages: 2 });
});
after(async () => {
  await bad.close();
  await good.close();
});
const get = (report, id) => report.results.find((r) => r.id === id);

test('the bad demo: password hashes, debug header and a page sent with a redirect', () => {
  const hashes = get(badReport, 'api.password-hashes');
  assert.equal(hashes.status, 'fail');
  assert.match(hashes.summary, /^4 password hashes can be read without a login/);
  assert.ok(!JSON.stringify(badReport).includes(FAKE.bcrypt.slice(0, -1)), 'hashes are masked');
  const dbg = get(badReport, 'security.debug-headers');
  assert.equal(dbg.status, 'fail');
  assert.equal(dbg.level, 'medium');
  assert.ok(dbg.evidence[0].endsWith('x-debug-token: a1b2c3'));
  const red = get(badReport, 'doors.redirect-body');
  assert.equal(red.status, 'fail');
  assert.ok(red.evidence[0].startsWith('/admin → /admin/login: 302 with '));
});

test('the good demo: none of the new rules fire, and missing optional headers are only info', () => {
  for (const id of ['api.password-hashes', 'security.debug-headers', 'doors.redirect-body']) assert.equal(get(goodReport, id), undefined, id);
  assert.deepEqual(goodReport.results.filter((r) => r.status === 'fail').map((r) => r.id), []);
  assert.equal(get(badReport, 'security.referrer').status, 'info', 'not set is safe by default');
  assert.equal(get(badReport, 'security.permissions').status, 'info');
});

function server(handler) {
  return new Promise((resolve) => {
    const s = http.createServer(handler);
    s.listen(0, '127.0.0.1', () => resolve({ url: `http://127.0.0.1:${s.address().port}`, close: () => new Promise((r) => s.close(r)) }));
  });
}

test('on a page: unsafe referrer meta tag, a hijacked CDN script, broken cookies', async () => {
  const s = await server((req, res) => {
    if (new URL(req.url, 'http://x').pathname !== '/') {
      res.writeHead(404, { 'content-type': 'text/html' });
      return res.end('<h1>Not found</h1>');
    }
    res.writeHead(200, {
      'content-type': 'text/html',
      'set-cookie': ['old=; Max-Age=0; Path=/', 'theme=dark; SameSite=Relaxed', 'sid=abc; HttpOnly; SameSite=None'],
    });
    return res.end('<!doctype html><html lang="en"><head><title>Shop</title><meta name="referrer" content="unsafe-url"><script src="https://cdn.bootcss.com/jquery/3.7.1/jquery.min.js"></script></head><body><h1>Shop</h1></body></html>');
  });
  try {
    const r = await scan(s.url, { timeout: 5, pages: 0, only: ['security', 'code'] });
    const f = (id) => r.results.find((x) => x.id === id);
    assert.equal(f('security.referrer').status, 'fail');
    assert.match(f('security.referrer').summary, /unsafe-url sends full page addresses/);
    assert.equal(f('code.third-party').level, 'critical');
    assert.match(f('code.third-party').summary, /cdn\.bootcss\.com, a domain known to serve malware/);
    const cookies = f('security.cookies');
    assert.ok(!cookies.evidence.some((e) => e.startsWith('old:')), 'a cookie being deleted is skipped');
    assert.ok(cookies.evidence.includes('theme: SameSite=Relaxed is not a valid value (use Lax, Strict or None)'));
    assert.ok(cookies.evidence.includes('sid: SameSite=None without Secure, so browsers reject the cookie'));
    assert.equal(cookies.level, 'medium');
  } finally {
    await s.close();
  }
});

test('GraphQL: a GraphQL answer to GET settles it, a refusal falls back to POST', async () => {
  const methods = [];
  const s = await server((req, res) => {
    const u = new URL(req.url, 'http://x');
    if (u.pathname === '/graphql') {
      methods.push(req.method);
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end('{"errors":[{"message":"GraphQL introspection is not allowed"}]}');
    }
    res.writeHead(404, { 'content-type': 'text/html' });
    return res.end('<h1>Not found</h1>');
  });
  try {
    const r = await scan(s.url, { timeout: 5, pages: 0, only: ['doors'] });
    assert.equal(r.results.find((x) => x.id === 'doors.graphql').status, 'pass');
    assert.deepEqual(methods, ['GET'], 'no POST when GET already got a GraphQL answer');
  } finally {
    await s.close();
  }
});
