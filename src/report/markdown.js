import { BUCKET, REPO_URL, VERSION, sortByLevel } from '../util.js';

const cell = (s) => String(s).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
const ICON = { pass: '✅', info: 'ℹ️', skip: '➖' };
const FAIL_ICON = { must: '❌', should: '⚠️', nice: '🔹' };

/** A short Markdown summary, for GitHub job summaries and pull request comments. */
export function renderMarkdown(report) {
  const { counts, verdict, score } = report;
  const icon = (r) => (r.status === 'fail' ? FAIL_ICON[BUCKET[r.level]] : ICON[r.status]);
  const out = [];
  out.push(`## GoLive Check: ${report.host}`);
  out.push('');
  out.push(`**Launch score ${score}/100 · ${verdict.text}**. ${verdict.detail}.${report.site ? ` Site type: ${report.site.label}.` : ''}`);
  out.push('');
  out.push('| ❌ Must fix | ⚠️ Should fix | 🔹 Nice to have | ✅ Passed |');
  out.push('|:-:|:-:|:-:|:-:|');
  out.push(`| ${counts.must} | ${counts.should} | ${counts.nice} | ${counts.passed} |`);

  const c = report.comparison;
  if (c) {
    out.push('');
    out.push(`**Changes ${c.sameSite ? 'since the last check' : `compared with ${c.base.host}`}:** score ${c.score.from} → ${c.score.to}${c.fixed.length ? `, ✅ ${c.fixed.length} fixed` : ''}${c.added.length ? `, ❌ ${c.added.length} new` : ''}.`);
    for (const r of c.added.slice(0, 10)) out.push(`- ❌ New: **${r.title}**: ${r.summary}`);
    for (const r of c.fixed.slice(0, 10)) out.push(`- ✅ Fixed: ${r.title}`);
  }

  for (const [bucket, label] of [
    ['must', 'Must fix before launch'],
    ['should', 'Should fix'],
  ]) {
    const list = sortByLevel(report.results.filter((r) => r.status === 'fail' && BUCKET[r.level] === bucket));
    if (!list.length) continue;
    out.push('');
    out.push(`### ${FAIL_ICON[bucket]} ${label}`);
    out.push('');
    list.forEach((r, i) => {
      out.push(`${i + 1}. **${r.title}**: ${r.summary}`);
      if (r.fix) out.push(`   <br>Fix: ${r.fix}`);
    });
  }

  if (report.ignored?.length) {
    out.push('');
    out.push(`<details><summary>Ignored by your rules file (${report.ignored.length})</summary>`);
    out.push('');
    out.push('| Check | Reason |');
    out.push('|---|---|');
    for (const r of report.ignored) out.push(`| ${cell(r.title)} (\`${r.id}\`) | ${cell(r.rule.reason)} |`);
    out.push('');
    out.push('</details>');
  }
  const warned = report.results.filter((r) => r.status === 'fail' && r.rule?.action === 'WARN');
  if (warned.length) {
    out.push('');
    out.push(`<sub>Never fails the job (WARN rules): ${warned.map((r) => `\`${r.id}\``).join(', ')}</sub>`);
  }

  out.push('');
  out.push(`<details><summary>Everything we checked (${report.results.length})</summary>`);
  out.push('');
  out.push('| | Check | Result |');
  out.push('|:-:|---|---|');
  for (const r of report.results) out.push(`| ${icon(r)} | ${cell(r.title)} | ${cell(r.summary)} |`);
  out.push('');
  out.push('</details>');
  out.push('');
  out.push(`<sub>Checked ${report.url} with [GoLive Check](${REPO_URL}) ${VERSION}. Automated checks find common mistakes; they do not replace a full security test.</sub>`);
  return out.join('\n');
}
