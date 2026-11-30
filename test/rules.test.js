// The rules file (--rules / the rules-file Action input).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { parseRules, ruleFor, applyRules, shouldFail } from '../src/rules.js';
import { summarize } from '../src/scan.js';
import { main } from '../src/cli.js';
import { startDemo } from '../demo/server.js';

const sink = () => {
  let text = '';
  return { write: (s) => (text += s), get text() { return text; }, isTTY: false };
};

test('parsing: tabs or 2+ spaces, comments, wildcards, an optional address regex', () => {
  const { rules, errors } = parseRules('# our rules\n\nsecurity.permissions\tIGNORE\t(no camera or microphone)\nseo.*  WARN  (SEO is not checked in CI)\ncode.secret.*\tfail\t(keys always stop a deploy)\nsecurity.hsts\tIGNORE\t(staging only)\t^https://staging\\.\n');
  assert.deepEqual(errors, []);
  assert.deepEqual(rules.map((r) => [r.line, r.id, r.action, r.reason]), [
    [3, 'security.permissions', 'IGNORE', 'no camera or microphone'],
    [4, 'seo.*', 'WARN', 'SEO is not checked in CI'],
    [5, 'code.secret.*', 'FAIL', 'keys always stop a deploy'],
    [6, 'security.hsts', 'IGNORE', 'staging only'],
  ]);
});

test('friendly errors, with line numbers', () => {
  const { errors } = parseRules('security.hsts\tMAYBE\t(x)\nsecurity.csp\tIGNORE\t()\nbad id!\tWARN\t(x)\nseo.title\tWARN\t(x)\t[unclosed\nfiles.env\n');
  assert.deepEqual(errors, [
    'line 1: "MAYBE" must be IGNORE, WARN or FAIL',
    'line 2: a reason is required, for example (accepted risk: staging only)',
    'line 3: "bad id!" is not a check id (like security.hsts, or security.* for a whole group)',
    'line 4: the address regex "[unclosed" is not valid (Invalid regular expression: /[unclosed/: Unterminated character class)',
    'line 5: expected "check-id<TAB>IGNORE|WARN|FAIL<TAB>(reason)", got "files.env"',
  ]);
});

test('which rule wins: exact id, then the longest wildcard; the address regex limits a rule', () => {
  const { rules } = parseRules('security.*\tWARN\t(a)\nsecurity.cookies\tFAIL\t(b)\nsecurity.c*\tIGNORE\t(c)\nseo.title\tIGNORE\t(d)\thttps://staging\\.');
  assert.equal(ruleFor(rules, 'security.cookies').reason, 'b');
  assert.equal(ruleFor(rules, 'security.csp').reason, 'c');
  assert.equal(ruleFor(rules, 'security.hsts').reason, 'a');
  assert.equal(ruleFor(rules, 'seo.title', 'https://example.com/'), null);
  assert.equal(ruleFor(rules, 'seo.title', 'https://staging.example.com/').reason, 'd');
});

test('IGNORE leaves the score and fail-on; WARN never fails; FAIL always fails', () => {
  const r = (id, status, level) => ({ id, group: id.split('.')[0], title: id, status, level, summary: '', evidence: [] });
  const make = () => ({ url: 'https://shop.example/', results: [r('security.hsts', 'fail', 'medium'), r('files.env', 'fail', 'critical'), r('seo.title', 'fail', 'low'), r('https.loads', 'pass', 'critical')] });
  const before = summarize(make().results);
  const { rules } = parseRules('files.env\tIGNORE\t(a test file, removed tomorrow)\nsecurity.hsts\tWARN\t(set by the CDN)\nseo.title\tFAIL\t(the title is our job)');
  const rep = applyRules(make(), rules, summarize);
  assert.deepEqual(rep.ignored.map((x) => [x.id, x.rule.reason]), [['files.env', 'a test file, removed tomorrow']]);
  assert.ok(!rep.results.some((x) => x.id === 'files.env'));
  assert.ok(rep.score > before.score, 'the ignored critical problem no longer caps the score');
  assert.equal(shouldFail(rep, 'none'), true, 'seo.title has a FAIL rule');
  const warnOnly = applyRules(make(), parseRules('files.env\tIGNORE\t(x)\nseo.title\tIGNORE\t(x)\nsecurity.hsts\tWARN\t(x)').rules, summarize);
  assert.equal(shouldFail(warnOnly, 'low'), false, 'a WARN rule never fails the job');
  assert.deepEqual(warnOnly.rules.unused, []);
});

// ---------- end to end ----------
let bad;
let dir;
before(async () => {
  bad = await startDemo('bad');
  dir = mkdtempSync(join(tmpdir(), 'golive-rules-'));
});
after(async () => {
  await bad.close();
  rmSync(dir, { recursive: true, force: true });
});

test('CLI --rules: ignored checks are listed with their reason; a FAIL rule sets exit code 1', async () => {
  const rules = join(dir, 'rules.tsv');
  writeFileSync(rules, 'files.*\tIGNORE\t(demo site: these files are fake)\nsecurity.*\tWARN\t(headers are set by the CDN in production)\nseo.title\tFAIL\t(the title must be right)\n');
  const json = join(dir, 'r.json');
  const md = join(dir, 'r.md');
  const out = sink();
  const code = await main([bad.url, '--rules', rules, '--json', json, '--md', md, '--no-html', '--fail-on', 'none', '--pages', '0', '--timeout', '5', '--only', 'files,security,seo'], { stdout: out, stderr: sink(), env: {} });
  assert.equal(code, 1, 'seo.title fails and has a FAIL rule');
  const report = JSON.parse(readFileSync(json, 'utf8'));
  assert.ok(report.ignored.length >= 3 && report.ignored.every((r) => r.id.startsWith('files.') && r.rule.reason === 'demo site: these files are fake'));
  assert.ok(!report.results.some((r) => r.id.startsWith('files.')));
  assert.ok(report.results.filter((r) => r.id.startsWith('security.')).every((r) => r.rule?.action === 'WARN'));
  assert.match(out.text, /Ignored by your rules file/);
  assert.match(readFileSync(md, 'utf8'), /Ignored by your rules file \(\d+\)/);
});

test('CLI --rules: a broken rules file stops before the scan, with the line', async () => {
  const rules = join(dir, 'broken.tsv');
  writeFileSync(rules, 'security.hsts\tSKIP\t(x)\n');
  const err = sink();
  const code = await main(['https://shop.example', '--rules', rules], { stdout: sink(), stderr: err, env: {} });
  assert.equal(code, 2);
  assert.match(err.text, /line 1: "SKIP" must be IGNORE, WARN or FAIL/);
});

test('Action: the rules-file input', async () => {
  const rules = join(dir, 'action-rules.tsv');
  writeFileSync(rules, '*\tWARN\t(report only, never block the deploy)\n');
  const outFile = join(dir, 'gh-output');
  writeFileSync(outFile, '');
  const action = fileURLToPath(new URL('../action/index.js', import.meta.url));
  const run = () =>
    new Promise((resolve) => {
      execFile(process.execPath, [action], {
        cwd: dir,
        env: { ...process.env, INPUT_URL: bad.url, INPUT_PAGES: '0', 'INPUT_RULES-FILE': rules, 'INPUT_FAIL-ON': 'low', GITHUB_OUTPUT: outFile, GITHUB_STEP_SUMMARY: '' },
        timeout: 60000,
      }, (error, stdout) => resolve({ code: error ? error.code : 0, stdout }));
    });
  const { code, stdout } = await run();
  assert.equal(code, 0, 'every check is WARN, so the job passes even with --fail-on low');
  assert.match(stdout, /::warning title=/);
  assert.match(readFileSync(outFile, 'utf8'), /^score=\d+$/m);
});
