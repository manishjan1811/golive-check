import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { parseYaml, YamlError } from '../scripts/yaml-lite.mjs';
import { convertTemplate, goRegex, slowRegex, Drop } from '../scripts/build-exposures.mjs';
import { loadPack, judge, selectProbes, detectStacks, maskMatch, needle, execRegex, expectedType, BUDGET, CATEGORIES } from '../src/checks/exposures.js';
import { createClient } from '../src/http.js';
import { scan } from '../src/scan.js';

const pack = loadPack();
const raw = JSON.parse(readFileSync(new URL('../data/exposures.json', import.meta.url), 'utf8'));
const byId = (id) => pack.probes.find((p) => p.id === id);
const base = (id) => id.replace(/-full$/, '');

// ---------- the YAML reader ----------
test('yaml-lite reads the shapes nuclei templates use', () => {
  const doc = parseYaml(`id: demo # a comment
info:
  name: "Demo \\"quoted\\" \\x41"
  severity: high
  description: |
    Line one
    Line two
  kept: |-
    a
    b
  tags: [a, 'b c', "d"]
  impact:
    Plain text that starts
    on the next line
http:
  - method: GET
    path:
    - "{{BaseURL}}/.env"
    - '{{BaseURL}}/it''s'
    matchers:
      - type: status
        status:
          - 200
      - type: word
        words:
          - 'long text that goes
            on'
`);
  assert.equal(doc.info.name, 'Demo "quoted" A');
  assert.equal(doc.info.description, 'Line one\nLine two\n');
  assert.equal(doc.info.kept, 'a\nb');
  assert.deepEqual(doc.info.tags, ['a', 'b c', 'd']);
  assert.equal(doc.info.impact, 'Plain text that starts on the next line');
  assert.deepEqual(doc.http[0].path, ['{{BaseURL}}/.env', "{{BaseURL}}/it's"]);
  assert.deepEqual(doc.http[0].matchers[0], { type: 'status', status: [200] });
  assert.deepEqual(doc.http[0].matchers[1].words, ['long text that goes on']);
});

test('yaml-lite refuses what it does not understand', () => {
  for (const bad of ['a: &x 1', 'a: *x', 'a: !!str 1', 'a: {b: 1}', 'a:\n\tb: 1', 'a: 1\na: 2', '---\na: 1', 'a: b: c', 'a: "open', 'a: >\n  folded']) {
    assert.throws(() => parseYaml(bad), YamlError, bad);
  }
});

// ---------- converting templates ----------
const tpl = (http, extra = '') => parseYaml(`id: t\ninfo:\n  name: T\n  severity: high\n${extra}http:\n${http}`);

test('Go regexes become JavaScript regexes', () => {
  assert.deepEqual(goRegex('(?mi)^APP_KEY='), { source: '^APP_KEY=', flags: 'im' });
  assert.deepEqual(goRegex('(?P<key>[a-z]+)'), { source: '(?<key>[a-z]+)', flags: '' });
  assert.throws(() => goRegex('a(?i)b'), Drop);
  assert.throws(() => goRegex('\\Aabc\\z'), Drop);
  assert.throws(() => goRegex('[[:alpha:]]+'), Drop);
  assert.throws(() => goRegex('(a+)+$'), Drop);
  assert.ok(slowRegex('(\\s|.)*x'));
  assert.ok(!slowRegex('machine [a-z]+(?:\\.[a-z0-9-]+)*'));
});

test('a simple template converts; anything active is dropped with a reason', () => {
  const p = convertTemplate(
    tpl(`  - method: GET
    path:
      - "{{BaseURL}}/.git-credentials"
    matchers-condition: and
    matchers:
      - type: word
        words: ["https://", "@github.com"]
        condition: and
      - type: dsl
        dsl:
          - "!contains(tolower(content_type), 'text/html')"
          - 'status_code == 200 || status_code == 206'
        condition: and
`),
    'x.yaml',
  );
  assert.deepEqual(p.paths, ['/.git-credentials']);
  assert.deepEqual(p.status, [200, 206]);
  assert.deepEqual(p.all, [{ part: 'body', words: ['https://', '@github.com'], condition: 'and' }]);
  assert.deepEqual(p.none, [{ part: 'content_type', words: ['text/html'], condition: 'and', case_insensitive: true }]);

  const reasons = {
    post: tpl('  - method: POST\n    path: ["{{BaseURL}}/x"]\n    matchers:\n      - type: word\n        words: [a]\n'),
    flow: tpl('  - method: GET\n    path: ["{{BaseURL}}/x"]\n    matchers:\n      - type: word\n        words: [a]\n', 'flow: http(1)\n'),
    steps: tpl('  - method: GET\n    path: ["{{BaseURL}}/x"]\n  - method: GET\n    path: ["{{BaseURL}}/y"]\n'),
    bypass: tpl('  - method: GET\n    path: ["{{BaseURL}}/actuator;/env"]\n    matchers:\n      - type: word\n        words: [a]\n'),
    overlong: tpl('  - method: GET\n    path: ["{{BaseURL}}/%c0%ae/etc"]\n    matchers:\n      - type: word\n        words: [a]\n'),
    vars: tpl('  - method: GET\n    path: ["{{BaseURL}}/{{randstr}}.php"]\n    matchers:\n      - type: word\n        words: [a]\n'),
    statusOnly: tpl('  - method: GET\n    path: ["{{BaseURL}}/x"]\n    matchers:\n      - type: status\n        status: [200]\n'),
    orStatus: tpl('  - method: GET\n    path: ["{{BaseURL}}/x"]\n    matchers:\n      - type: word\n        words: [a]\n      - type: status\n        status: [200]\n'),
    dsl: tpl('  - method: GET\n    path: ["{{BaseURL}}/x"]\n    matchers:\n      - type: dsl\n        dsl: ["len(body) > 10"]\n'),
    creds: tpl('  - method: GET\n    path: ["{{BaseURL}}/x"]\n    headers:\n      Authorization: Basic YWRtaW46YWRtaW4=\n    matchers:\n      - type: word\n        words: [a]\n'),
    payloads: tpl('  - method: GET\n    path: ["{{BaseURL}}/{{u}}/{{p}}"]\n    payloads:\n      u: [a]\n      p: [b]\n    matchers:\n      - type: word\n        words: [a]\n'),
  };
  for (const [name, doc] of Object.entries(reasons)) assert.throws(() => convertTemplate(doc, 'x.yaml'), Drop, name);

  // One list of plain paths in "payloads" is the same as listing the paths.
  const listed = convertTemplate(tpl('  - method: GET\n    path: ["{{BaseURL}}{{paths}}"]\n    payloads:\n      paths: ["/.env.old", "/.env.{{DN}}"]\n    matchers:\n      - type: word\n        words: [a]\n'), 'x.yaml');
  assert.deepEqual(listed.paths, ['/.env.old']);
});

test('expected file types', () => {
  assert.equal(expectedType('/.aws/config'), 'text');
  assert.equal(expectedType('/terraform.tfstate'), 'json');
  assert.equal(expectedType('/install.php'), 'html');
  assert.equal(expectedType('/actuator/mappings'), 'html');
  assert.equal(expectedType('/opcache-status/'), 'html');
});

// ---------- the data file ----------
test('data/exposures.json: licence header, source on every probe, sane values', () => {
  assert.equal(raw.source, 'https://github.com/projectdiscovery/nuclei-templates');
  assert.match(raw.license, /^MIT/);
  assert.match(raw.templates.commit, /^[0-9a-f]{40}$/);
  assert.ok(raw.templates.tag);
  const ids = new Set();
  const tiers = { A: 0, B: 0, C: 0 };
  for (const p of raw.probes) {
    assert.ok(!ids.has(p.id), `duplicate ${p.id}`);
    ids.add(p.id);
    tiers[p.tier]++;
    assert.match(p.src, /^http\/.+\.yaml$/, p.id);
    assert.ok(['critical', 'high', 'medium', 'low'].includes(p.level), p.id);
    assert.ok(CATEGORIES.some((c) => c.id === p.cat), p.id);
    assert.ok(p.why.length > 20 && p.fix.length > 10, p.id);
    assert.ok(p.paths.length && p.paths.every((x) => x.startsWith('/') && !/;|%c0|\.\./i.test(x)), p.id);
    assert.ok([...p.all, ...p.any].length, p.id);
  }
  assert.ok(tiers.A >= 40 && tiers.B >= 20 && tiers.C >= 20, JSON.stringify(tiers));
  const files = readFileSync(new URL('../src/checks/files.js', import.meta.url), 'utf8');
  for (const p of raw.probes) for (const x of p.paths) assert.ok(!files.includes(`['${x}',`), `${x} is already in files.js`);
});

test('no template regex is slow on a 64 KB page without its required text', () => {
  for (const p of pack.probes) {
    for (const m of [...p.all, ...p.any, ...p.none]) {
      (m.re || []).forEach((re, k) => {
        const chars = [...new Set(re.source.replace(/\\./g, '').replace(/[^\w\s"':=.,/-]/g, ''))].join('') || 'a';
        for (const filler of ['a', ' ', 'a-', chars, `${chars}\n`, '"x": "', 'machine a-']) {
          const input = filler.repeat(Math.ceil(65536 / filler.length)).slice(0, 65536);
          const t = performance.now();
          execRegex(m, k, input);
          assert.ok(performance.now() - t < 250, `${p.id} ${re} is slow on "${filler.slice(0, 10)}"`);
        }
      });
    }
  }
  // The one regex that would be slow (an open-ended class before ":5432:") is skipped by its required text.
  assert.equal(needle('([a-zA-Z0-9.-]+):5432:([a-z]+)'), ':5432:');
  assert.equal(needle('^APP_(NAME|KEY)=', 'im'), 'app_');
  assert.equal(needle('a|b'), null);
  assert.equal(needle('abc?d'), null);
});

// ---------- fixtures built from each probe's own matchers ----------
const SAMPLES = {
  netrc: 'machine api.example.com\n  login deploy\n  password hunter2hunter2\n',
  'mysql-config-exposure': '[client]\nuser=root\npassword=Sup3rSecretPw\n',
  'postgres-credentials-exposure': 'db.example.com:5432:shop:deploy:Sup3rSecretPw\n',
  'aws-config': '[default]\nregion = ap-south-1\noutput = json\n',
  'terraformrc-credentials-exposure': 'credentials "app.terraform.io" {\n  token = "abc.atlasv1.Sup3rSecret"\n}\n',
  'circleci-config': 'version: 2.1\n',
  'laravel-env': 'APP_NAME=Shop\nAPP_KEY=base64:Sup3rSecretKeyValue\nDB_PASSWORD=Sup3rSecretPw\n',
  'ruby-secrets-file': 'production:\n  secret_key_base: 0123456789abcdef0123456789abcdef\n',
  'vscode-mcp-json': '"mcpServers": { "x": { "command": "npx" } }',
  'mysql-dump': '-- MySQL\nCREATE TABLE users (id int);\nINSERT INTO users VALUES (1);\n',
  'nextjs-vite-public-env': '<script>{"NEXT_PUBLIC_SUPABASE_URL":"https://abc.supabase.co"}</script>',
  'graphql-voyager': '<script src="/voyager.min.js"></script>',
  'wordpress-installer-log': 'DUPLICATOR-LITE: INSTALL-LOG\n',
  'wp-mailchimp-log-exposure': '[2024-01-01 10:00:00] ERROR: list failed\n',
};
const CT = { json: 'application/json', text: 'text/plain', html: 'text/html; charset=utf-8', binary: 'application/octet-stream' };

function positive(p, path = p.paths[0]) {
  const type = p.expect || expectedType(path);
  const lines = [];
  const bin = [];
  const headers = { 'content-type': CT[type] };
  const extra = [];
  const use = (m) => {
    if (m.binary) return bin.push(Buffer.from(m.binary[0], 'hex'));
    if (m.regex) return lines.unshift(SAMPLES[base(p.id)]);
    const words = m.condition === 'and' ? m.words : [m.words[0]];
    if (m.part === 'content_type') headers['content-type'] = words.join('; ');
    else if (m.part === 'header') extra.push(...words);
    else lines.push(...words);
  };
  p.all.forEach(use);
  if (p.any.length) use(p.any[0]);
  if (extra.length) headers['x-fixture'] = extra.join(' ');
  let body = lines.join('\n');
  if (type === 'json') body = `{ ${body} }`;
  return { status: p.status[0], headers, body: Buffer.concat([Buffer.from(body), ...bin]) };
}

// A tiny site whose answers each test sets.
let server;
let origin;
let route = () => ({ status: 404, headers: { 'content-type': 'text/html' }, body: '<h1>Not found</h1>' });
const log = [];
before(async () => {
  server = http.createServer((req, res) => {
    log.push(req.url);
    const r = route(req);
    res.writeHead(r.status, r.headers);
    res.end(r.body);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  origin = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

const client = createClient({ timeout: 5000, maxRequests: 100000 });
const fetchAt = (path) => client.request(origin + path, { maxBytes: 65536, cache: false });
const NOT_FOUND = { status: 404, headers: { 'content-type': 'text/html' }, body: '<!doctype html><title>Not found</title><h1>Sorry, this page does not exist</h1>' };
const HOME = { status: 200, headers: { 'content-type': 'text/html' }, body: '<!doctype html><title>Acme</title><h1>Welcome to Acme</h1><p>We sell shoes.</p>' };

test('every probe finds a positive fixture built from its own words', async () => {
  const bases = [];
  route = (req) => (req.url === '/' ? HOME : NOT_FOUND);
  bases.push(await fetchAt('/golive-check-missing-1234'), await fetchAt('/'));
  for (const p of pack.probes) {
    for (const path of p.paths) {
      const fixture = positive(p, path);
      route = (req) => (req.url === path ? fixture : NOT_FOUND);
      const r = await fetchAt(path);
      const found = judge(p, r, path, path === '/' ? [] : bases);
      assert.ok(found, `${p.id} did not match its own fixture at ${path}`);
      assert.ok(found.length, p.id);
    }
  }
});

test('no probe matches an SPA page, a 404 page, a firewall page, an empty answer, a JSON error or an HTML article', async () => {
  const words = (p, path) => positive(p, path).body.toString('latin1').replace(/</g, '&lt;');
  const spa = (path, p) => ({
    status: 200,
    headers: { 'content-type': 'text/html' },
    body: `<!doctype html><html><head><meta name="nonce" content="${Math.random()}"><link rel="canonical" href="${origin}${path}"><title>Acme app</title>
<script type="module" src="/assets/index-4f2a.js"></script></head><body><div id="root"></div><pre>${words(p, path)}</pre></body></html>`,
  });
  for (const p of pack.probes) {
    // Home-page probes read the home page by design.
    for (const path of p.paths.filter((x) => x !== '/')) {
      const cases = {
        spa: () => spa(path, p),
        notFound: () => ({ status: 404, headers: { 'content-type': 'text/html' }, body: `<h1>${path} was not found</h1>${words(p, path)}` }),
        challenge403: () => ({ status: 403, headers: { 'content-type': 'text/html' }, body: `<title>Just a moment...</title><script src="/cdn-cgi/challenge-platform/h/b/orchestrate"></script>${words(p, path)}` }),
        challenge503: () => ({ status: 503, headers: { 'content-type': 'text/html' }, body: `<title>Just a moment...</title>cf-chl-opt ${words(p, path)}` }),
        empty: () => ({ status: 200, headers: { 'content-type': 'text/plain' }, body: '' }),
        jsonError: () => ({ status: 200, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ error: 'Not Found', message: `No route for GET ${origin}${path}`, path, status: 404 }) }),
        // A real HTML page (say, a blog post that quotes the file) where a file is expected.
        article: () => ({ status: 200, headers: { 'content-type': 'text/html' }, body: `<!doctype html><title>How we deploy</title><article><pre>${words(p, path)}</pre></article>` }),
      };
      if ((p.expect || expectedType(path)) === 'html') delete cases.article; // an installer or debug page is HTML
      for (const [name, make] of Object.entries(cases)) {
        route = name === 'spa' ? (req) => spa(req.url, p) : (req) => (req.url === path ? make() : NOT_FOUND);
        const bases = [await fetchAt('/golive-check-missing-abcd'), await fetchAt('/')];
        const r = await fetchAt(path);
        assert.equal(judge(p, r, path, bases), null, `${p.id} matched the ${name} page at ${path}`);
      }
    }
  }
});

// ---------- budget and stack gating ----------
const STACKS = [[], ['php'], ['wordpress', 'php'], ['laravel', 'php', 'graphql'], ['spring', 'java'], ['aspnet'], ['node', 'next', 'js', 'graphql'], ['static', 'js', 'vite']];

test(`the default mode sends at most ${BUDGET} requests; full sends all; off sends none`, () => {
  const total = new Set(pack.probes.flatMap((p) => p.paths.filter((x) => x !== '/').map((x) => `${x} ${p.accept || ''} ${p.follow || 0}`))).size;
  for (const s of STACKS) {
    const sel = selectProbes(pack.probes, { stacks: new Set(s) });
    assert.ok(sel.requests <= BUDGET, `${s}: ${sel.requests}`);
    assert.ok(sel.run.filter((p) => p.tier === 'A').length >= 30, `${s}: tier A must run`);
  }
  assert.equal(selectProbes(pack.probes, { mode: 'full' }).requests, total);
  assert.ok(total > BUDGET);
  assert.equal(selectProbes(pack.probes, { mode: 'off' }).run.length, 0);
  assert.ok(selectProbes(pack.probes, { budget: 10 }).requests <= 10);
});

test('tier B and C follow the stack', () => {
  const ids = (s) => new Set(selectProbes(pack.probes, { stacks: new Set(s) }).run.map((p) => p.id));
  assert.ok(!ids([]).has('springboot-httptrace'));
  assert.ok(ids(['spring', 'java']).has('springboot-httptrace'));
  assert.ok(ids(['laravel', 'php']).has('laravel-debug-enabled') && !ids(['php']).has('laravel-debug-enabled'));
  assert.ok(ids(['wordpress', 'php']).has('wordpress-installer-log') && !ids(['laravel', 'php']).has('wordpress-installer-log'));
  assert.ok(ids([]).has('joomla-installer'), 'unknown runtime: installers run');
  assert.ok(ids(['php']).has('joomla-installer') && !ids(['php']).has('ghost-cms-installer'), 'PHP site: PHP installers only');
  assert.ok(!ids(['static']).has('joomla-installer'), 'static host: no installers');
  assert.ok(ids(['static']).has('gitea-installer'), 'home-page probes cost nothing and always run');
  assert.ok(!ids([]).has('laravel-env-full') && selectProbes(pack.probes, { mode: 'full' }).run.some((p) => p.id === 'laravel-env-full'));
});

test('stack detection from headers, cookies and pages GoLive already has', () => {
  const ctx = (o = {}) => ({
    site: o.site || {},
    platform: o.platform || 'generic',
    page: { headers: o.headers || {}, cookies: o.cookies || [], text: o.html || '' },
    notFound: { text: o.nf || '', cookies: [] },
    found: { js: (o.js || []).map((text) => ({ text })) },
  });
  const has = (o, tag) => detectStacks(ctx(o)).has(tag);
  assert.ok(has({ site: { cms: 'WordPress' } }, 'wordpress') && has({ site: { cms: 'WordPress' } }, 'php'));
  assert.ok(has({ cookies: ['laravel_session=abc; path=/'] }, 'laravel'));
  assert.ok(has({ cookies: ['JSESSIONID=1'] }, 'spring'));
  assert.ok(has({ nf: '<h1>Whitelabel Error Page</h1>' }, 'spring'));
  assert.ok(has({ headers: { 'x-powered-by': 'PHP/8.2' } }, 'php'));
  assert.ok(has({ headers: { 'x-aspnet-version': '4.0' } }, 'aspnet'));
  assert.ok(has({ js: ['fetch("/graphql")'] }, 'graphql'));
  assert.ok(has({ platform: 'github-pages' }, 'static'));
  assert.ok(!has({}, 'php') && !has({}, 'spring'));
});

test('evidence never shows a secret value', () => {
  assert.equal(maskMatch('password=hunter2hunter2'), 'password=***');
  assert.equal(maskMatch('db.example.com:5432:shop:deploy:pw'), 'db.example.com:***');
  assert.equal(maskMatch('"NEXT_PUBLIC_API_KEY": "abcdef"'), '"NEXT_PUBLIC_API_KEY": "***"');
  assert.equal(maskMatch('APP_KEY='), 'APP_KEY=');
});

// ---------- the whole scan against a leaky local site ----------
const SECRET = 'ghp_FAKE0123456789abcdefFAKE0123456789';
function leakySite({ laravel = false, cloudflare = false } = {}) {
  const files = {
    '/.git-credentials': { status: 200, headers: { 'content-type': 'text/plain' }, body: `https://deploy:${SECRET}@github.com\n` },
    '/terraform.tfstate': { status: 200, headers: { 'content-type': 'application/json' }, body: `{"version": 4, "outputs": {"db_password": {"value": "${SECRET}"}}, "resources": []}` },
    '/.env.old': { status: 200, headers: { 'content-type': 'text/plain' }, body: `APP_NAME=Shop\nAPP_KEY=${SECRET}\nDB_PASSWORD=${SECRET}\n` },
    '/installation/index.php': { status: 200, headers: { 'content-type': 'text/html' }, body: '<title>Joomla! Web Installer</title><h2>Main Configuration</h2>' },
    '/_ignition/health-check': { status: 200, headers: { 'content-type': 'application/json' }, body: '{"can_execute_commands":true}' },
  };
  return (req) => {
    const path = req.url.split('?')[0];
    const cookies = laravel ? { 'set-cookie': ['XSRF-TOKEN=abc; path=/', 'laravel_session=xyz; path=/; httponly'] } : {};
    if (cloudflare && path !== '/') return { status: 403, headers: { 'content-type': 'text/html' }, body: '<title>Just a moment...</title>' };
    if (path === '/') return { ...HOME, headers: { ...HOME.headers, 'x-powered-by': 'PHP/8.3', ...cookies } };
    return files[path] || NOT_FOUND;
  };
}

test('a scan reports each kind of leak once, with masked evidence and learn links', async () => {
  route = leakySite({ laravel: true });
  const report = await scan(origin, { timeout: 5, pages: 0, only: ['exposures'] });
  const r = Object.fromEntries(report.results.map((x) => [x.id, x]));
  assert.equal(r['exposures.configs'].status, 'fail');
  assert.equal(r['exposures.configs'].level, 'critical');
  assert.match(r['exposures.configs'].summary, /Git passwords file/);
  assert.match(r['exposures.configs'].summary, /More \.env files/);
  assert.equal(r['exposures.backups'].status, 'fail');
  assert.equal(r['exposures.debug'].status, 'fail');
  assert.match(r['exposures.debug'].summary, /Laravel debug mode/);
  assert.equal(r['exposures.installers'].status, 'fail');
  assert.match(r['exposures.installers'].summary, /Joomla/);
  assert.ok(r['exposures.configs'].learn.includes('exposed-secrets'));
  assert.ok(r['exposures.configs'].evidence.some((e) => e.includes('/.git-credentials')));
  assert.ok(!r['exposures.probes'], 'no pass line when something is open');
  assert.ok(!JSON.stringify(report).includes(SECRET.slice(4)), 'a secret leaked into the report');
});

test('a home page that redirects to the installer is still reported', async () => {
  const installer = { status: 200, headers: { 'content-type': 'text/html' }, body: '<title>Joomla! Web Installer</title><h2>Main Configuration</h2>' };
  route = (req) => (req.url === '/' ? { status: 302, headers: { location: '/installation/index.php' }, body: '' } : req.url === '/installation/index.php' ? installer : NOT_FOUND);
  const report = await scan(origin, { timeout: 5, pages: 0, only: ['exposures'] });
  const r = report.results.find((x) => x.id === 'exposures.installers');
  assert.equal(r?.status, 'fail');
  assert.match(r.summary, /Joomla installer/);
});

test('stack gating and the budget in a real scan', async () => {
  log.length = 0;
  route = leakySite();
  const plain = await scan(origin, { timeout: 5, pages: 0, only: ['exposures'] });
  assert.ok(!log.includes('/_ignition/health-check'), 'no Laravel probes without Laravel');
  assert.equal(plain.results.find((x) => x.id === 'exposures.debug'), undefined);
  assert.ok(log.filter((u) => pack.probes.some((p) => p.paths.includes(u.split('?')[0]))).length <= BUDGET);

  log.length = 0;
  await scan(origin, { timeout: 5, pages: 0, only: ['exposures'], exposures: 'full' });
  assert.ok(log.filter((u) => pack.probes.some((p) => p.paths.includes(u.split('?')[0]))).length > BUDGET);

  log.length = 0;
  const off = await scan(origin, { timeout: 5, pages: 0, only: ['exposures'], exposures: 'off' });
  assert.equal(off.results[0].status, 'skip');
  assert.ok(!log.some((u) => u === '/.git-credentials'));
});

test('a site behind a firewall challenge gives no findings, and no false "all clear"', async () => {
  route = leakySite({ cloudflare: true });
  const report = await scan(origin, { timeout: 5, pages: 0, only: ['exposures'] });
  assert.deepEqual(report.results.map((x) => [x.id, x.status]), [['exposures.probes', 'skip']]);
  assert.match(report.results[0].summary, /firewall/);
});
