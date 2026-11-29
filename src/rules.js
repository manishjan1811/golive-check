// A rules file decides what to do with checks, like ZAP's baseline rules file.
// One rule per line, separated by tabs:
//
//   check-id <TAB> IGNORE|WARN|FAIL <TAB> (reason) [<TAB> address regex]
//
//   security.permissions	IGNORE	(we use no camera or microphone)
//   seo.*	WARN	(SEO is not our job in this pipeline)
//   code.secret.*	FAIL	(a leaked key must always stop the deploy)
//   security.hsts	IGNORE	(staging only)	^https://staging\.
//
// IGNORE: left out of the score and of --fail-on, but listed under "Ignored" with the reason.
// WARN:   shown as usual, but never fails the job.
// FAIL:   a failed check always fails the job, whatever --fail-on says.
// Lines starting with # are comments. A * in the check id matches anything.
import { levelAtLeast } from './util.js';

const ACTIONS = ['IGNORE', 'WARN', 'FAIL'];

/** Read a rules file. Returns { rules, errors: ['line 3: …'] }. */
export function parseRules(text) {
  const rules = [];
  const errors = [];
  String(text || '')
    .split(/\r?\n/)
    .forEach((raw, i) => {
      const line = raw.replace(/\s+$/, '');
      const n = i + 1;
      if (!line.trim() || line.trim().startsWith('#')) return;
      // Tabs, as in ZAP's file. Editors that turn tabs into spaces: 2 or more spaces work too.
      const cols = (line.includes('\t') ? line.split('\t') : line.split(/ {2,}/)).map((c) => c.trim()).filter((c, j) => c || j < 3);
      if (cols.length < 3) {
        errors.push(`line ${n}: expected "check-id<TAB>IGNORE|WARN|FAIL<TAB>(reason)", got "${line.slice(0, 80)}"`);
        return;
      }
      const [id, actionRaw, reasonRaw, urlRaw] = cols;
      const action = actionRaw.toUpperCase();
      if (!/^[a-z0-9*][a-z0-9.*_-]*$/i.test(id)) errors.push(`line ${n}: "${id}" is not a check id (like security.hsts, or security.* for a whole group)`);
      if (!ACTIONS.includes(action)) errors.push(`line ${n}: "${actionRaw}" must be IGNORE, WARN or FAIL`);
      const reason = (reasonRaw || '').replace(/^\((.*)\)$/, '$1').trim();
      if (!reason) errors.push(`line ${n}: a reason is required, for example (accepted risk: staging only)`);
      let url = null;
      if (urlRaw) {
        try {
          url = new RegExp(urlRaw);
        } catch (e) {
          errors.push(`line ${n}: the address regex "${urlRaw}" is not valid (${e.message})`);
        }
      }
      if (cols.length > 4) errors.push(`line ${n}: too many columns (at most 4: id, action, reason, address regex)`);
      const re = new RegExp(`^${id.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`, 'i');
      rules.push({ line: n, id, re, action, reason, url, wildcard: id.includes('*') });
    });
  return { rules, errors };
}

/** The rule for one check: an exact id beats a wildcard, and a longer wildcard beats a shorter one. */
export function ruleFor(rules, id, siteUrl = '') {
  const fits = rules.filter((r) => r.re.test(id) && (!r.url || r.url.test(siteUrl)));
  fits.sort((a, b) => Number(a.wildcard) - Number(b.wildcard) || b.id.replace(/\*/g, '').length - a.id.replace(/\*/g, '').length);
  return fits[0] || null;
}

/**
 * Apply rules to a report, in place. Ignored results move to report.ignored; WARN and FAIL
 * results get r.rule. The score is counted again by `summarize`.
 */
export function applyRules(report, rules, summarize) {
  const kept = [];
  const ignored = [];
  const used = new Set();
  for (const r of report.results) {
    const rule = ruleFor(rules, r.id, report.url);
    if (!rule) {
      kept.push(r);
      continue;
    }
    used.add(rule);
    if (rule.action === 'IGNORE') ignored.push({ ...r, rule: { action: 'IGNORE', reason: rule.reason, line: rule.line } });
    else kept.push({ ...r, rule: { action: rule.action, reason: rule.reason, line: rule.line } });
  }
  report.results = kept;
  report.ignored = ignored;
  report.rules = { count: rules.length, unused: rules.filter((r) => !used.has(r)).map((r) => `line ${r.line}: ${r.id}`) };
  if (summarize) Object.assign(report, summarize(kept));
  return report;
}

/** Whether the job should fail: FAIL rules always count, WARN rules never, the rest by --fail-on. */
export function shouldFail(report, failOn) {
  return report.results.some((r) => r.status === 'fail' && r.rule?.action !== 'WARN' && (r.rule?.action === 'FAIL' || levelAtLeast(r.level, failOn)));
}
