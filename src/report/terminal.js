import { BUCKET, VERSION, sortByLevel, formatDuration } from '../util.js';

export function palette(enabled) {
  const c = (code) => (s) => (enabled ? `\x1b[${code}m${s}\x1b[0m` : String(s));
  return {
    red: c('31'),
    green: c('32'),
    yellow: c('33'),
    purple: c('38;5;141'),
    dim: c('2'),
    bold: c('1'),
  };
}

function wrap(text, width, indent) {
  const words = String(text).split(/\s+/);
  const lines = [];
  let line = '';
  for (const w of words) {
    if (line && (line + ' ' + w).length > width) {
      lines.push(line);
      line = w;
    } else line = line ? `${line} ${w}` : w;
  }
  if (line) lines.push(line);
  return lines.map((l, i) => (i ? indent + l : l)).join('\n');
}

export function renderTerminal(report, { color = true, quiet = false, columns = 100, htmlPath = null, pdfPath = null } = {}) {
  const base = palette(color);
  const perLine = (fn) => (s) => String(s).split('\n').map((l) => fn(l)).join('\n');
  const k = Object.fromEntries(Object.entries(base).map(([name, fn]) => [name, perLine(fn)]));
  const width = Math.max(60, Math.min(columns, 110));
  const out = [];
  const mark = (r) => {
    if (r.status === 'pass') return k.green('✔');
    if (r.status === 'fail') {
      const b = BUCKET[r.level];
      return b === 'must' ? k.red('✘') : b === 'should' ? k.yellow('!') : k.dim('·');
    }
    return k.dim(r.status === 'info' ? 'i' : '–');
  };
  const when = new Date(report.startedAt).toLocaleString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' });

  out.push('');
  out.push(`  ${k.bold('GoLive Check')} ${k.dim(VERSION)}  ${k.dim('·')}  ${report.url}`);
  if (report.site) out.push(`  ${k.purple(report.site.label)}`);
  out.push(k.dim(`  ${when} · ${report.requests} requests · ${formatDuration(report.durationMs)}${report.platform.id === 'generic' ? '' : ` · host: ${report.platform.name}`}`));

  if (!quiet) {
    for (const g of report.groups) {
      const rows = report.results.filter((r) => r.group === g.id);
      if (!rows.length) continue;
      out.push('');
      out.push(`  ${k.bold(g.name)}`);
      for (const r of rows) {
        const title = r.title.length > 40 ? `${r.title.slice(0, 39)}…` : r.title.padEnd(40);
        const summary = wrap(r.summary, width - 46, ' '.repeat(46));
        out.push(`  ${mark(r)} ${r.status === 'fail' ? title : k.dim(title)}  ${k.dim(summary)}`);
        if (r.status === 'fail') {
          for (const e of r.evidence.slice(0, 3)) out.push(k.dim(`      ${e.length > width - 8 ? `${e.slice(0, width - 9)}…` : e}`));
        }
      }
    }
  }

  const { score, verdict, counts } = report;
  const tone = verdict.key === 'ready' ? k.green : verdict.key === 'almost' ? k.yellow : k.red;
  out.push('');
  out.push(k.dim(`  ${'─'.repeat(Math.min(width - 4, 72))}`));
  out.push(`  ${k.bold('Launch score')}  ${tone(k.bold(`${score}/100`))}   ${tone(k.bold(verdict.text))}  ${k.dim(verdict.detail)}`);
  out.push(
    `  ${counts.must ? k.red(`✘ ${counts.must} must fix`) : k.dim('✘ 0 must fix')}   ${counts.should ? k.yellow(`! ${counts.should} should fix`) : k.dim('! 0 should fix')}   ${k.dim(`· ${counts.nice} nice to have`)}   ${k.green(`✔ ${counts.passed} passed`)}`,
  );

  const must = sortByLevel(report.results.filter((r) => r.status === 'fail' && BUCKET[r.level] === 'must'));
  if (must.length) {
    out.push('');
    out.push(`  ${k.bold(k.red('Must fix before launch'))}`);
    const pad = must.length > 9 ? 4 : 3;
    const ind = ' '.repeat(pad + 2);
    must.forEach((r, i) => {
      out.push(`  ${k.bold(`${i + 1}.`.padEnd(pad))}${k.bold(r.title)}`);
      out.push(k.dim(`${ind}${wrap(r.summary, width - pad - 4, ind)}`));
      if (r.fix) out.push(`${ind}${k.purple('Fix:')} ${wrap(r.fix, width - pad - 9, `${ind}     `)}`);
    });
  }
  const should = report.results.filter((r) => r.status === 'fail' && BUCKET[r.level] === 'should');
  if (should.length && quiet) {
    out.push('');
    out.push(`  ${k.yellow('Should fix:')} ${wrap(should.map((r) => r.title).join(', '), width - 16, '              ')}`);
  }
  if (report.ignored?.length) {
    out.push('');
    out.push(`  ${k.dim(`Ignored by your rules file (${report.ignored.length}):`)}`);
    for (const r of report.ignored.slice(0, 8)) out.push(k.dim(`    ${r.id}  ${r.rule.reason}`));
    if (report.ignored.length > 8) out.push(k.dim(`    +${report.ignored.length - 8} more`));
  }
  const warned = report.results.filter((r) => r.status === 'fail' && r.rule?.action === 'WARN');
  if (warned.length) out.push(k.dim(`  Never fails the job (WARN rules): ${warned.map((r) => r.id).join(', ')}`));
  const cmp = report.comparison;
  if (cmp) {
    const d = cmp.score.to - cmp.score.from;
    const label = cmp.sameSite ? `since ${new Date(cmp.base.startedAt).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })}` : `compared with ${cmp.base.host}`;
    out.push('');
    out.push(`  ${k.bold('Changes')} ${k.dim(label)}   score ${cmp.score.from} → ${cmp.score.to} ${d > 0 ? k.green(`(+${d})`) : d < 0 ? k.red(`(${d})`) : k.dim('(same)')}`);
    for (const r of cmp.added.slice(0, 8)) out.push(`  ${k.red('✘ new')}     ${r.title} ${k.dim(`· ${r.summary.slice(0, 70)}`)}`);
    if (cmp.added.length > 8) out.push(k.dim(`            +${cmp.added.length - 8} more new`));
    for (const r of cmp.fixed.slice(0, 8)) out.push(`  ${k.green('✔ fixed')}   ${r.title}`);
    if (cmp.fixed.length > 8) out.push(k.dim(`            +${cmp.fixed.length - 8} more fixed`));
    if (!cmp.fixed.length && !cmp.added.length) out.push(k.dim('  No checks changed'));
    if (cmp.still.length) out.push(k.dim(`  ${cmp.still.length} problems are still open`));
  }
  if (report.headerFix) {
    out.push('');
    out.push(`  ${k.purple('Header fix:')} ready to copy${report.headerFix.platform === 'generic' ? '' : ` for ${report.headerFix.platformName}`}${htmlPath ? ' in the HTML report' : ' (use --html to save it)'}`);
  }
  if (htmlPath) {
    out.push(`  ${k.purple('Report:')}     ${htmlPath}  ${k.dim('(open it in your browser)')}`);
  }
  if (pdfPath) out.push(`  ${k.purple('PDF:')}        ${pdfPath}`);
  out.push('');
  return out.join('\n');
}
