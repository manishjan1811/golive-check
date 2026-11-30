import { BUCKET, REPO_URL, VERSION, escapeHtml as e, plural, sortByLevel, formatDuration } from '../util.js';

const safeUrl = (u) => (/^https?:\/\//i.test(u || '') ? u : null);

const CSS = `
:root{
  --bg:#f6f6f7;--surface:#fff;--sunken:#f1f1f3;--line:rgba(24,24,32,.09);--line-2:rgba(24,24,32,.16);
  --text:#18181b;--text-2:#4f4f58;--muted:#85858f;
  --accent:#7d4fd6;--accent-soft:rgba(125,79,214,.09);
  --must:#cf222e;--must-soft:rgba(207,34,46,.08);--should:#b07a00;--should-soft:rgba(191,135,0,.11);
  --nice:#8a8f99;--pass:#1a7f37;--pass-soft:rgba(26,127,55,.09);
  --mono:ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,monospace;
  --sans:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Noto Sans",sans-serif;
}
@media (prefers-color-scheme:dark){:root{
  --bg:#0e0f12;--surface:#16181c;--sunken:#111316;--line:rgba(255,255,255,.08);--line-2:rgba(255,255,255,.14);
  --text:#e7e7ea;--text-2:#a8a8b2;--muted:#74747e;
  --accent:#a985f2;--accent-soft:rgba(169,133,242,.12);
  --must:#ff7b72;--must-soft:rgba(255,123,114,.1);--should:#d9a733;--should-soft:rgba(217,167,51,.12);
  --nice:#7c818c;--pass:#3fb950;--pass-soft:rgba(63,185,80,.1);
}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 var(--sans)}
a{color:var(--accent);text-underline-offset:3px}
.mono{font-family:var(--mono);font-size:13px}
.doc{max-width:920px;margin:0 auto;padding:32px 24px 64px}
.top{display:flex;justify-content:space-between;align-items:center;gap:16px;margin-bottom:24px;color:var(--text-2);font-size:14px}
.brand{display:flex;align-items:center;gap:8px;color:var(--text);font-weight:600}
.brand svg{color:var(--accent)}
.brand a{display:flex;align-items:center;gap:8px;color:inherit;text-decoration:none}
.brand .logo{height:28px;width:auto;max-width:160px;object-fit:contain}
.card{background:var(--surface);border:1px solid var(--line);border-radius:16px}
.hero{padding:28px}
.hero .label{margin:0 0 4px;color:var(--muted);font-size:13px}
.hero h1{margin:0;font-size:28px;line-height:1.2;font-weight:600;letter-spacing:-.01em;word-break:break-word}
.hero .url{margin:4px 0 0;color:var(--text-2);word-break:break-all}
.kind{display:inline-block;margin:12px 0 0;font-size:13px;color:var(--accent);background:var(--accent-soft);border-radius:999px;padding:2px 10px}
.verdict{display:flex;align-items:center;gap:20px;margin-top:24px;padding-top:24px;border-top:1px solid var(--line)}
.score{display:flex;align-items:baseline;gap:2px;font-variant-numeric:tabular-nums}
.score .num{font-size:56px;line-height:1;font-weight:500;letter-spacing:-.03em}
.score .of{color:var(--muted);font-size:18px}
.hgrade{margin-left:auto;display:flex;flex-direction:column;align-items:center;min-width:72px;padding:8px 12px;border:1px solid var(--line);border-radius:10px}
.hgrade .gl{font-size:28px;line-height:1.1;font-weight:600}
.hgrade .gt{font-size:12px;color:var(--muted)}
.hgrade.g-a .gl{color:var(--pass,#1a7f37)}.hgrade.g-d .gl,.hgrade.g-f .gl{color:var(--must,#cf222e)}
.vtext{margin:0;font-size:20px;font-weight:600}
.vdetail{margin:2px 0 0;color:var(--text-2)}
.v-ready .num,.v-ready .vtext{color:var(--pass)}
.v-almost .num,.v-almost .vtext{color:var(--should)}
.v-not-ready .num,.v-not-ready .vtext{color:var(--must)}
.counts{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin:24px 0 0;padding:0}
.counts div{background:var(--sunken);border-radius:10px;padding:12px 14px}
.counts dt{color:var(--text-2);font-size:13px}
.counts dd{margin:2px 0 0;font-size:22px;font-weight:500;font-variant-numeric:tabular-nums}
.counts .c-must dd{color:var(--must)}.counts .c-should dd{color:var(--should)}.counts .c-pass dd{color:var(--pass)}
.by{margin:16px 0 0;color:var(--muted);font-size:13px}
h2{font-size:18px;font-weight:600;margin:40px 0 12px;display:flex;align-items:center;gap:8px}
h2 .n{font-size:13px;font-weight:500;color:var(--text-2);background:var(--sunken);border:1px solid var(--line);border-radius:999px;padding:0 8px;font-variant-numeric:tabular-nums}
.runway{list-style:none;margin:0;padding:8px 20px}
.runway li{display:grid;grid-template-columns:200px 1fr auto;align-items:center;gap:16px;padding:12px 0;border-bottom:1px solid var(--line)}
.runway li:last-child{border-bottom:0}
.runway .gname{font-weight:500}
.lights{display:flex;flex-wrap:wrap;gap:6px}
.light{width:10px;height:10px;border-radius:50%;background:var(--line-2)}
.light.pass{background:var(--pass)}.light.must{background:var(--must)}.light.should{background:var(--should)}.light.nice{background:var(--nice)}
.light.info,.light.skip{background:transparent;box-shadow:inset 0 0 0 1.5px var(--line-2)}
.legend{display:flex;flex-wrap:wrap;gap:6px 16px;margin:10px 4px 0;color:var(--text-2);font-size:13px}
.legend span{display:inline-flex;align-items:center;gap:6px}
.legend i{display:inline-block;width:10px;height:10px;border-radius:50%}
.gcount{color:var(--text-2);font-size:13px;font-variant-numeric:tabular-nums;white-space:nowrap}
.finding{padding:20px 24px;margin-bottom:12px;break-inside:avoid}
.fhead{display:flex;align-items:flex-start;gap:10px}
.fhead h3{margin:0;font-size:16px;font-weight:600;flex:1;line-height:1.4}
.dot{flex:none;width:10px;height:10px;border-radius:50%;margin-top:6px}
.dot.must{background:var(--must)}.dot.should{background:var(--should)}.dot.nice{background:var(--nice)}
.chip{flex:none;font-size:12px;color:var(--text-2);border:1px solid var(--line);border-radius:999px;padding:1px 8px;white-space:nowrap}
.fsum{margin:8px 0 0 20px;color:var(--text)}
.evidence{margin:10px 0 0 20px;padding:10px 12px;background:var(--sunken);border-radius:8px;list-style:none;color:var(--text-2);overflow-wrap:anywhere}
.evidence li{unicode-bidi:plaintext}
.evidence li+li{margin-top:4px}
.fgrid{display:grid;grid-template-columns:1fr 1fr;gap:20px;margin:16px 0 0 20px}
.fgrid .label{margin:0 0 4px;font-size:13px;color:var(--muted)}
.fgrid p{margin:0}
.learn{display:inline-block;margin:14px 0 0 20px;font-size:14px}
.nice-list{list-style:none;margin:0;padding:4px 20px}
.nice-list li{padding:12px 0;border-bottom:1px solid var(--line)}
.nice-list li:last-child{border-bottom:0}
.nice-list b{font-weight:500}
.nice-list span{display:block;color:var(--text-2);font-size:14px}
.phone{display:flex;gap:24px;align-items:flex-start;padding:20px 24px}
.phone img{flex:none;width:206px;height:auto;border-radius:18px;border:6px solid var(--sunken);box-shadow:0 0 0 1px var(--line-2)}
.phone .label{margin:0 0 8px;color:var(--muted);font-size:13px}
.phone p{margin:0 0 12px}
.phone b{font-weight:600}
.changes{padding:16px 24px}
.changes .delta{margin:0 0 8px;font-size:15px}
.changes .delta span{margin-left:6px;font-weight:600;color:var(--muted)}
.changes .delta .up{color:var(--pass)}.changes .delta .down{color:var(--must)}
.changes ul{list-style:none;margin:0;padding:0}
.changes li{display:flex;flex-wrap:wrap;align-items:baseline;gap:4px 8px;padding:8px 0;border-top:1px solid var(--line)}
.changes li .dot{margin:0;align-self:center}
.changes li b{font-weight:600}
.changes li span:last-child{flex-basis:100%;color:var(--text-2);font-size:14px;padding-left:18px}
.changes .none{margin:8px 0 0;color:var(--text-2)}
.dot.pass{background:var(--pass)}
.fix{padding:20px 24px}
.fix p{margin:0 0 12px;color:var(--text-2)}
.codebox{border:1px solid var(--line);border-radius:10px;overflow:hidden;background:var(--sunken)}
.codehead{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:6px 8px 6px 14px;border-bottom:1px solid var(--line);font:13px var(--mono);color:var(--text-2)}
.codebox pre{margin:0;padding:14px;overflow:auto;font:13px/1.6 var(--mono);color:var(--text)}
.copy{font:500 13px var(--sans);color:var(--text);background:var(--surface);border:1px solid var(--line-2);border-radius:8px;padding:3px 10px;cursor:pointer}
.copy:hover{border-color:var(--accent)}
.copy:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.file{font-family:var(--mono);font-size:13px;color:var(--text)}
details.group{border-bottom:1px solid var(--line)}
details.group:last-child{border-bottom:0}
details.group summary{display:flex;justify-content:space-between;gap:12px;padding:14px 20px;cursor:pointer;font-weight:500;list-style:none}
details.group summary::-webkit-details-marker{display:none}
details.group summary::after{content:"+";color:var(--muted);font-weight:400}
details.group[open] summary::after{content:"–"}
details.group summary .gcount{margin-left:auto}
table{width:100%;border-collapse:collapse;font-size:14px}
td{padding:10px 20px;border-top:1px solid var(--line);vertical-align:top}
td.s{width:28px;padding-right:0}
td.t{width:38%;font-weight:500}
td.r{color:var(--text-2);overflow-wrap:anywhere}
.si{display:inline-block;width:10px;height:10px;border-radius:50%;margin-top:5px}
.limits{padding:20px 24px;color:var(--text-2)}
.limits p{margin:0}
.limits p+p{margin-top:8px}
footer{margin-top:32px;color:var(--muted);font-size:13px;display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap}
footer a{color:var(--text-2)}
@media (max-width:680px){
  .doc{padding:20px 16px 48px}
  .hero{padding:20px}
  .verdict{gap:16px}.score .num{font-size:44px}
  .counts{grid-template-columns:repeat(2,1fr)}
  .runway li{grid-template-columns:1fr auto;gap:8px 12px}
  .runway .lights{grid-column:1/-1;grid-row:2}
  .fgrid{grid-template-columns:1fr;gap:12px}
  .fsum,.evidence,.fgrid,.learn{margin-left:0}
  .phone{flex-direction:column}
  .finding{padding:16px}
  td{padding:10px 12px}td.t{width:auto}
}
@media print{
  :root{--bg:#fff;--surface:#fff;--sunken:#f5f5f6}
  body{background:#fff;font-size:12.5px}
  .doc{max-width:none;padding:0}
  .copy{display:none}
  .card{border-color:#ddd}
  h2{break-after:avoid}
}
`;

const MARK = `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9.5"/><path d="m8 12.5 2.8 2.8L16.5 9"/></svg>`;

function bucketOf(r) {
  return r.status === 'fail' ? BUCKET[r.level] : r.status;
}

function finding(r, groupName) {
  const b = BUCKET[r.level];
  const learn = safeUrl(r.learn);
  return `<article class="card finding" id="${e(r.id)}">
  <div class="fhead"><span class="dot ${b}" aria-hidden="true"></span><h3>${e(r.title)}</h3><span class="chip">${e(groupName)}</span></div>
  <p class="fsum">${e(r.summary)}</p>
  ${r.evidence.length ? `<ul class="evidence mono">${r.evidence.map((x) => `<li>${e(x)}</li>`).join('')}</ul>` : ''}
  ${r.why || r.fix ? `<div class="fgrid">${r.why ? `<div><p class="label">Why it matters</p><p>${e(r.why)}</p></div>` : ''}${r.fix ? `<div><p class="label">How to fix</p><p>${e(r.fix)}</p></div>` : ''}</div>` : ''}
  ${learn ? `<a class="learn" href="${e(learn)}" target="_blank" rel="noopener">Learn more on VAPT_Notes →</a>` : ''}
</article>`;
}

const STATUS_TEXT = { pass: 'Passed', info: 'Info', skip: 'Skipped', must: 'Must fix', should: 'Should fix', nice: 'Nice to have' };

function hexToRgb(hex) {
  const h = hex.replace('#', '');
  const full = h.length === 3 ? h.split('').map((c) => c + c).join('') : h;
  const n = parseInt(full, 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

/**
 * opts: { preparedBy, preparedFor, brand: { name, logo (data: URI), color (#hex), url }, credit }
 */
export function renderHtml(report, { preparedBy = null, preparedFor = null, brand = {}, credit = true } = {}) {
  const b = brand || {};
  const brandUrl = safeUrl(b.url);
  const accent = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.test(b.color || '') ? b.color : null;
  const accentCss = accent ? `:root{--accent:${accent};--accent-soft:rgba(${hexToRgb(accent).join(',')},.1)}` : '';
  const logo = /^data:image\/(png|jpe?g|webp|gif|svg\+xml);base64,[A-Za-z0-9+/=]+$/.test(b.logo || '') ? b.logo : null;
  const brandBlock = logo
    ? `<img class="logo" src="${logo}" alt="${e(b.name || 'Logo')}">${b.name ? `<span>${e(b.name)}</span>` : ''}`
    : b.name
      ? `<span>${e(b.name)}</span>`
      : `${MARK}<span>GoLive Check</span>`;
  const by = preparedBy || b.name || null;
  const groupName = Object.fromEntries(report.groups.map((g) => [g.id, g.name]));
  const fails = (bucket) => sortByLevel(report.results.filter((r) => r.status === 'fail' && BUCKET[r.level] === bucket));
  const must = fails('must');
  const should = fails('should');
  const nice = fails('nice');
  const { counts, verdict, score } = report;
  const date = new Date(report.startedAt);
  const dateText = date.toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' });

  const runway = report.groups
    .map((g) => {
      const rows = report.results.filter((r) => r.group === g.id);
      if (!rows.length) return '';
      const scored = rows.filter((r) => r.status === 'pass' || r.status === 'fail');
      const passed = scored.filter((r) => r.status === 'pass').length;
      const lights = rows
        .map((r) => `<span class="light ${bucketOf(r)}" title="${e(`${STATUS_TEXT[bucketOf(r)]}: ${r.title}`)}"></span>`)
        .join('');
      return `<li><span class="gname">${e(g.name)}</span><span class="lights" aria-hidden="true">${lights}</span><span class="gcount">${scored.length ? `${passed} of ${scored.length} passed` : 'not checked'}</span></li>`;
    })
    .join('');

  const all = report.groups
    .map((g) => {
      const rows = report.results.filter((r) => r.group === g.id);
      if (!rows.length) return '';
      const scored = rows.filter((r) => r.status === 'pass' || r.status === 'fail');
      const passed = scored.filter((r) => r.status === 'pass').length;
      return `<details class="group"><summary><span>${e(g.name)}</span><span class="gcount">${passed} of ${scored.length} passed</span></summary><table><tbody>${rows
        .map(
          (r) =>
            `<tr><td class="s"><span class="si light ${bucketOf(r)}" title="${STATUS_TEXT[bucketOf(r)]}"></span></td><td class="t">${e(r.title)}</td><td class="r">${e(r.summary)}</td></tr>`,
        )
        .join('')}</tbody></table></details>`;
    })
    .join('');

  const hf = report.headerFix;
  const fixBlock = hf
    ? `<h2 id="header-fix">Copy-paste header fix${hf.platform === 'generic' ? '' : ` <span class="n">${e(hf.platformName)}</span>`}</h2>
<section class="card fix">
  <p>${e(hf.note)}</p>
  ${hf.text ? `<div class="codebox"><div class="codehead"><span>${e(hf.file || 'HTML <head>')}</span><button class="copy" type="button" data-copy="fixcode">Copy</button></div><pre id="fixcode">${e(hf.text)}</pre></div>` : ''}
  ${hf.cspNote ? `<p style="margin:12px 0 0">${e(hf.cspNote)}</p>` : ''}
</section>`
    : '';

  const section = (title, list, cls) =>
    list.length ? `<h2 class="${cls}">${title} <span class="n">${list.length}</span></h2>${list.map((r) => finding(r, groupName[r.group])).join('')}` : '';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="robots" content="noindex">
<title>${e(b.name || 'GoLive Check')} · ${e(report.host)}</title>
<style>${CSS}${accentCss}</style>
</head>
<body>
<main class="doc">
  <header class="top">
    <div class="brand">${brandUrl ? `<a href="${e(brandUrl)}">${brandBlock}</a>` : brandBlock}</div>
    <div>Launch report · ${e(dateText)}</div>
  </header>

  <section class="card hero v-${e(verdict.key)}">
    <p class="label">${preparedFor ? `Prepared for ${e(preparedFor)} · ` : ''}Website checked</p>
    <h1>${e(report.host)}</h1>
    <p class="url mono">${e(report.url)}</p>
    ${report.site ? `<p class="kind">${e(report.site.label)}</p>` : ''}
    <div class="verdict">
      <div class="score" aria-label="Launch score ${score} out of 100"><span class="num">${score}</span><span class="of">/100</span></div>
      <div><p class="vtext">${e(verdict.text)}</p><p class="vdetail">${e(verdict.detail)}</p></div>
      ${report.headersGrade ? `<div class="hgrade g-${e(report.headersGrade.grade[0].toLowerCase())}" title="${e(report.headersGrade.notes.join(' · ') || 'No points taken off')}"><span class="gl">${e(report.headersGrade.grade)}</span><span class="gt">Headers grade</span></div>` : ''}
    </div>
    <dl class="counts">
      <div class="c-must"><dt>Must fix</dt><dd>${counts.must}</dd></div>
      <div class="c-should"><dt>Should fix</dt><dd>${counts.should}</dd></div>
      <div><dt>Nice to have</dt><dd>${counts.nice}</dd></div>
      <div class="c-pass"><dt>Passed</dt><dd>${counts.passed}</dd></div>
    </dl>
    <p class="by">${by ? `Prepared by ${e(by)} · ` : ''}${report.platform.id === 'generic' ? '' : `Hosted on ${e(report.platform.name)} · `}${plural(report.requests, 'request')} in ${formatDuration(report.durationMs)}${report.deep ? ' · deep database check on' : ''}</p>
  </section>

  <h2>Preflight</h2>
  <ol class="card runway">${runway}</ol>
  <p class="legend"><span><i class="light pass"></i>Passed</span><span><i class="light must"></i>Must fix</span><span><i class="light should"></i>Should fix</span><span><i class="light nice"></i>Nice to have</span><span><i class="light skip"></i>Skipped or info</span></p>

  ${
    report.screenshot
      ? `<h2>On a phone</h2>
  <section class="card phone"><img src="${report.screenshot}" alt="The home page on a 412 px wide phone screen" width="206" height="458"><div><p class="label">Opened in headless Chrome on a 412 × 915 screen</p>${report.results
        .filter((r) => r.group === 'browser' && ['browser.vitals', 'browser.errors', 'browser.cookies', 'browser.mobile-layout', 'browser.weight'].includes(r.id))
        .map((r) => `<p><b>${e(r.title)}</b><br>${e(r.summary)}</p>`)
        .join('')}</div></section>`
      : ''
  }

  ${
    report.comparison
      ? (() => {
          const c = report.comparison;
          const d = c.score.to - c.score.from;
          const when = c.sameSite ? `since the check on ${new Date(c.base.startedAt).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' })}` : `compared with ${c.base.host}`;
          const row = (r, cls, word) => `<li><span class="dot ${cls}" aria-hidden="true"></span><b>${word}</b> ${e(r.title)}<span>${e(r.summary)}</span></li>`;
          return `<h2>What changed <span class="n">${e(when)}</span></h2>
  <section class="card changes"><p class="delta">Score <b>${c.score.from}</b> → <b>${c.score.to}</b> <span class="${d > 0 ? 'up' : d < 0 ? 'down' : ''}">${d > 0 ? `+${d}` : d < 0 ? d : 'no change'}</span></p>
  <ul>${c.fixed.map((r) => row(r, 'pass', 'Fixed')).join('')}${c.added.map((r) => row(r, 'must', 'New')).join('')}</ul>
  ${!c.fixed.length && !c.added.length ? '<p class="none">No checks changed.</p>' : ''}${c.still.length ? `<p class="none">${c.still.length} problems are still open (listed below).</p>` : ''}</section>`;
        })()
      : ''
  }

  ${section('Must fix before launch', must, 'h-must')}
  ${section('Should fix', should, 'h-should')}
  ${
    nice.length
      ? `<h2>Nice to have <span class="n">${nice.length}</span></h2><ul class="card nice-list">${nice
          .map((r) => `<li><b>${e(r.title)}</b><span>${e(r.summary)}${r.fix ? ` · ${e(r.fix)}` : ''}</span></li>`)
          .join('')}</ul>`
      : ''
  }
  ${fixBlock}

  <h2>Everything we checked <span class="n">${report.results.length}</span></h2>
  <section class="card">${all}</section>
  ${
    report.ignored?.length
      ? `<h2>Ignored <span class="n">${report.ignored.length}</span></h2><ul class="card nice-list">${report.ignored
          .map((r) => `<li><b>${e(r.title)}</b><span>${e(r.id)} · ${e(r.rule.reason)} (left out of the score by your rules file)</span></li>`)
          .join('')}</ul>`
      : ''
  }

  ${
    report.pages?.length > 1
      ? `<h2>Pages we checked <span class="n">${report.pages.length}</span></h2>
  <section class="card"><details class="group"><summary><span>Every page, its status and load time</span><span class="gcount">${report.pages.filter((p) => p.status === 200).length} of ${report.pages.length} OK</span></summary><table><tbody>${report.pages
    .map((p) => {
      const ok = p.status === 200;
      const notes = [p.noindex ? 'noindex' : '', p.inSitemap ? 'in sitemap' : ''].filter(Boolean).join(' · ');
      let short = p.url;
      try {
        const u = new URL(p.url);
        short = u.pathname + u.search;
      } catch {
        /* keep */
      }
      return `<tr><td class="s"><span class="si light ${ok ? 'pass' : 'must'}" title="${e(String(p.status))}"></span></td><td class="t mono">${e(short)}</td><td class="r">${e(String(p.status))} · ${e(String(p.ms ?? '–'))} ms${p.title ? ` · ${e(p.title.slice(0, 70))}` : ''}${notes ? ` · ${e(notes)}` : ''}</td></tr>`;
    })
    .join('')}</tbody></table></details></section>`
      : ''
  }

  <h2>What this check does not cover</h2>
  <section class="card limits">
    <p>GoLive Check read ${report.pages?.length > 1 ? `${report.pages.length} pages of the site` : 'the home page'}, its own JavaScript and a list of common files, without logging in and without attacking anything. It finds common launch mistakes quickly.</p>
    <p>A clean report does not mean the site has no security bugs. Logins, payments, forms and APIs need a proper penetration test.</p>
  </section>

  <footer>
    <span>${brandUrl ? `<a href="${e(brandUrl)}">${e(b.name || brandUrl)}</a>${credit ? ' · ' : ''}` : ''}${credit ? `Made with <a href="${REPO_URL}">GoLive Check</a> ${e(VERSION)}` : ''}</span>
    <span>${e(date.toISOString().replace('T', ' ').slice(0, 16))} UTC</span>
  </footer>
</main>
<script>
document.querySelectorAll('[data-copy]').forEach(function (b) {
  b.addEventListener('click', function () {
    var t = document.getElementById(b.getAttribute('data-copy')).textContent;
    navigator.clipboard.writeText(t).then(function () { b.textContent = 'Copied'; setTimeout(function () { b.textContent = 'Copy'; }, 1500); });
  });
});
window.addEventListener('beforeprint', function () { document.querySelectorAll('details').forEach(function (d) { d.open = true; }); });
</script>
</body>
</html>
`;
}
