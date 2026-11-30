// GitHub Action entry point. Zero dependencies: it reads inputs from the
// environment and writes outputs and the job summary to the files GitHub provides.
import { appendFileSync, writeFileSync } from 'node:fs';
import { scan, summarize } from '../src/scan.js';
import { parseRules, applyRules, shouldFail } from '../src/rules.js';
import { compareReports } from '../src/compare.js';
import { readFileSync, existsSync } from 'node:fs';
import { renderHtml } from '../src/report/html.js';
import { renderMarkdown } from '../src/report/markdown.js';
import { renderTerminal } from '../src/report/terminal.js';
import { BUCKET, LEVELS } from '../src/util.js';

const input = (name, fallback = '') => (process.env[`INPUT_${name.toUpperCase()}`] || '').trim() || fallback;
const escData = (s) => String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
const escProp = (s) => escData(s).replace(/:/g, '%3A').replace(/,/g, '%2C');

function output(name, value) {
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `${name}=${String(value).replace(/\r?\n/g, ' ')}\n`);
}

async function run() {
  const url = input('url');
  const failOn = input('fail-on', 'high').toLowerCase();
  const deep = input('deep', 'false').toLowerCase() === 'true';
  const reportPath = input('report', 'golive-report.html');
  const preparedBy = input('prepared-by');
  const pages = Math.max(0, Math.min(200, parseInt(input('pages', '25'), 10) || 0));

  if (!url) {
    console.log('::error title=GoLive Check::The "url" input is required');
    process.exitCode = 1;
    return;
  }
  if (![...LEVELS, 'none'].includes(failOn)) {
    console.log(`::error title=GoLive Check::fail-on must be one of ${[...LEVELS, 'none'].join(', ')}`);
    process.exitCode = 1;
    return;
  }

  let rules = null;
  const rulesFile = input('rules-file');
  if (rulesFile) {
    if (!existsSync(rulesFile)) {
      console.log(`::error title=GoLive Check::The rules file ${escData(rulesFile)} was not found`);
      process.exitCode = 1;
      return;
    }
    const parsed = parseRules(readFileSync(rulesFile, 'utf8'));
    if (parsed.errors.length) {
      for (const err of parsed.errors.slice(0, 20)) console.log(`::error file=${escProp(rulesFile)},title=GoLive Check rules file::${escData(err)}`);
      process.exitCode = 1;
      return;
    }
    rules = parsed.rules;
  }

  let report;
  try {
    report = await scan(url, { deep, pages, browser: input('browser', 'false').toLowerCase() === 'true', psiKey: process.env.PAGESPEED_API_KEY || null, psi: !!process.env.PAGESPEED_API_KEY });
  } catch (e) {
    console.log(`::error title=GoLive Check::${escData(e.message)}`);
    process.exitCode = 1;
    return;
  }

  if (rules) applyRules(report, rules, summarize);

  const compareWith = input('compare');
  if (compareWith && existsSync(compareWith)) {
    try {
      const base = JSON.parse(readFileSync(compareWith, 'utf8'));
      if (rules) applyRules(base, rules, summarize);
      report.comparison = compareReports(base, report);
    } catch (e) {
      console.log(`::warning title=GoLive Check::Could not compare with ${escData(compareWith)}: ${escData(e.message)}`);
    }
  }
  if (input('json')) writeFileSync(input('json'), `${JSON.stringify(report, null, 2)}\n`);
  writeFileSync(reportPath, renderHtml(report, { preparedBy: preparedBy || null, preparedFor: input('prepared-for') || null }));
  console.log(renderTerminal(report, { color: true, columns: 110, htmlPath: reportPath }));
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${renderMarkdown(report)}\n`);

  for (const r of report.results) {
    if (r.status !== 'fail') continue;
    const kind = r.rule?.action === 'FAIL' ? 'error' : r.rule?.action === 'WARN' ? 'warning' : { must: 'error', should: 'warning', nice: 'notice' }[BUCKET[r.level]];
    console.log(`::${kind} title=${escProp(r.title)}::${escData(`${r.summary}${r.fix ? `. Fix: ${r.fix}` : ''}`)}`);
  }

  output('score', report.score);
  output('verdict', report.verdict.key);
  output('must-fix', report.counts.must);
  output('should-fix', report.counts.should);
  output('report', reportPath);

  if (shouldFail(report, failOn)) {
    console.log(`::error title=GoLive Check::Problems at level "${failOn}" or worse (or a FAIL rule) were found. See the job summary.`);
    process.exitCode = 1;
  }
}

run();
