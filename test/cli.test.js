import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtempSync, readFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { startDemo } from '../demo/server.js';

const BIN = fileURLToPath(new URL('../bin/golive-check.js', import.meta.url));
const ACTION = fileURLToPath(new URL('../action/index.js', import.meta.url));
let bad;
let good;
let dir;

function run(file, args, opts = {}) {
  return new Promise((resolve) => {
    execFile(process.execPath, [file, ...args], { cwd: dir, timeout: 60000, ...opts }, (err, stdout, stderr) => {
      resolve({ code: err ? err.code : 0, stdout, stderr });
    });
  });
}

before(async () => {
  bad = await startDemo('bad');
  good = await startDemo('good');
  dir = mkdtempSync(join(tmpdir(), 'golive-test-'));
});
after(async () => {
  await bad.close();
  await good.close();
  rmSync(dir, { recursive: true, force: true });
});

test('exit code 1 and a saved HTML report when must-fix problems exist', async () => {
  const r = await run(BIN, [bad.url, '--no-color']);
  assert.equal(r.code, 1);
  assert.match(r.stdout, /Launch score/);
  assert.match(r.stdout, /Must fix before launch/);
  assert.ok(existsSync(join(dir, 'golive-report-127.0.0.1.html')));
});

test('exit code 0 for a clean site, and --fail-on none never fails', async () => {
  assert.equal((await run(BIN, [good.url, '--no-html'])).code, 0);
  assert.equal((await run(BIN, [bad.url, '--no-html', '--fail-on', 'none'])).code, 0);
});

test('--json - prints JSON only', async () => {
  const r = await run(BIN, [good.url, '--json', '-', '--no-html']);
  const j = JSON.parse(r.stdout);
  assert.equal(j.tool, 'golive-check');
  assert.equal(j.score, 100);
});

test('--only runs just the chosen groups', async () => {
  const r = await run(BIN, [bad.url, '--json', '-', '--no-html', '--only', 'seo,language', '--fail-on', 'none']);
  const j = JSON.parse(r.stdout);
  assert.deepEqual([...new Set(j.results.map((x) => x.group))].sort(), ['language', 'seo']);
});

test('bad input gives exit code 2 and a clear message', async () => {
  const a = await run(BIN, [bad.url, '--fail-on', 'sometimes']);
  assert.equal(a.code, 2);
  assert.match(a.stderr, /--fail-on must be one of/);
  const b = await run(BIN, [bad.url, '--only', 'magic']);
  assert.equal(b.code, 2);
  assert.match(b.stderr, /Unknown group: magic/);
  const d = await run(BIN, [bad.url, '--dns', 'not-an-ip']);
  assert.equal(d.code, 2);
  assert.match(d.stderr, /--dns must be "system" or IP addresses/);
  const c = await run(BIN, ['http://127.0.0.1:1']);
  assert.equal(c.code, 2);
  assert.match(c.stderr, /Could not open/);
});

test('the GitHub Action writes outputs, a job summary and annotations', async () => {
  const out = join(dir, 'gh-output');
  const summary = join(dir, 'gh-summary');
  const r = await run(ACTION, [], {
    env: { ...process.env, INPUT_URL: bad.url, 'INPUT_FAIL-ON': 'high', INPUT_REPORT: 'action-report.html', GITHUB_OUTPUT: out, GITHUB_STEP_SUMMARY: summary },
  });
  assert.equal(r.code, 1);
  assert.match(r.stdout, /::error title=\.env file is public::/);
  const o = readFileSync(out, 'utf8');
  assert.match(o, /^verdict=not-ready$/m);
  assert.match(o, /^report=action-report\.html$/m);
  assert.match(readFileSync(summary, 'utf8'), /## GoLive Check: 127\.0\.0\.1/);
  assert.ok(existsSync(join(dir, 'action-report.html')));
});
