#!/usr/bin/env node
// Builds data/exposures.json from a checkout of projectdiscovery/nuclei-templates (MIT).
// The templates are read as data only: nothing from them is run.
//
//   node scripts/build-exposures.mjs --templates <nuclei-templates folder> [--tag v10.5.3]
//   node scripts/build-exposures.mjs --templates <folder> --survey http/exposures   (what converts, and why not)
//
// Only scripts/exposures-allowlist.json decides what goes in. Each listed template is converted
// to GoLive's probe format; templates that need anything beyond one passive GET are dropped
// and the reason is printed.
import { readFileSync, writeFileSync, existsSync, readdirSync, statSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join, dirname, relative } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseYaml, YamlError } from './yaml-lite.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

export class Drop extends Error {}
const drop = (why) => {
  throw new Drop(why);
};

const LEVEL = { critical: 'critical', high: 'high', medium: 'medium', low: 'low', info: 'low', unknown: 'low' };
const PART = { body: 'body', header: 'header', all_headers: 'header', content_type: 'content_type', response: 'all', all: 'all' };
const TEMPLATE_KEYS = new Set(['id', 'info', 'http']);
const REQUEST_KEYS = new Set(['method', 'path', 'raw', 'matchers', 'matchers-condition', 'extractors', 'stop-at-first-match', 'max-size', 'redirects', 'host-redirects', 'max-redirects', 'headers', 'payloads', 'attack', 'disable-path-automerge', 'id']);
const MATCHER_KEYS = new Set(['type', 'part', 'words', 'regex', 'status', 'binary', 'dsl', 'condition', 'negative', 'case-insensitive', 'name', 'internal', 'match-all']);
const RAW_HEADERS = /^(host|accept|accept-language|accept-encoding|connection|user-agent|upgrade-insecure-requests|cache-control)$/i;
// Path tricks that bypass proxies or need a vulnerable parser: not passive, not for GoLive.
const BYPASS = /\.\.|;|%(?:c0|c1|e0|2e|2f|5c|00|25|u)|\\|\/\/|[\s<>"'`#]/i;

/** A Go (RE2) regex as a JS { source, flags }, or a Drop. */
export function goRegex(src) {
  let s = String(src);
  let flags = '';
  const lead = s.match(/^\(\?([a-zA-Z]+)\)/);
  if (lead) {
    if (/[^ims]/.test(lead[1])) drop(`regex flag (?${lead[1]})`);
    flags = [...new Set(lead[1])].sort().join('');
    s = s.slice(lead[0].length);
  }
  s = s.replace(/\(\?P</g, '(?<');
  const bare = s.replace(/\\\\/g, '');
  if (/\(\?[a-zA-Z-]+[):]/.test(bare)) drop('regex with inline flags in the middle');
  if (/\\[AzZQEpPCX]|\[\[:/.test(bare)) drop('regex uses Go-only syntax');
  try {
    new RegExp(s, flags);
  } catch {
    drop('regex is not valid JavaScript');
  }
  if (slowRegex(s)) drop('regex could be slow in JavaScript (nested repeat)');
  return { source: s, flags };
}

/**
 * True for an open-ended repeat of a group that can itself repeat or branch, like (a+)+ or (\s|.)*:
 * JavaScript backtracks on those and can hang. A group whose every round starts with a fixed
 * character that nothing else in the group can match, like (?:\.[a-z]+)*, is safe.
 */
export function slowRegex(s) {
  const stack = [];
  let inClass = false;
  for (let k = 0; k < s.length; k++) {
    const c = s[k];
    const top = stack[stack.length - 1];
    if (c === '\\') {
      if (top && top.first === undefined) top.first = /[a-zA-Z0-9]/.test(s[k + 1]) || /[*+?{]/.test(s[k + 2] || '') ? null : s[k + 1];
      k++;
    } else if (inClass) {
      if (c === ']') inClass = false;
    } else if (c === '[') {
      inClass = true;
      if (top && top.first === undefined) top.first = null;
    } else if (c === '(') {
      if (top && top.first === undefined) top.first = null;
      const head = s.slice(k).match(/^\((?:\?(?::|<[a-zA-Z]\w*>|=|!|<=|<!))?/)[0];
      stack.push({ start: k + head.length, rep: false, alt: false, first: undefined });
      k += head.length - 1;
    } else if (c === '|' && top) top.alt = true;
    else if (/[*+?{]/.test(c) && top) top.rep = true;
    else if (c === ')' && top) {
      stack.pop();
      const q = s.slice(k + 1);
      const open = /^[*+]|^\{\d+,\}/.test(q);
      const body = s.slice(top.start, k);
      const delimited = top.first && !top.alt && !body.slice(body.indexOf(top.first) + 1).includes(top.first) && !/(^|[^\\])\.|\\[SWD]|\[\^/.test(body);
      if (open && (top.rep || top.alt) && !delimited) return true;
      if (stack.length) stack[stack.length - 1].rep ||= top.rep || open;
    } else if (top && top.first === undefined) top.first = /[*+?{]/.test(s[k + 1] || '') || c === '.' ? null : c;
  }
  return false;
}

// ---------- the tiny DSL whitelist ----------
function splitTop(s, sep) {
  const out = [];
  let depth = 0;
  let q = null;
  let start = 0;
  for (let k = 0; k < s.length; k++) {
    const c = s[k];
    if (q) {
      if (c === '\\') k++;
      else if (c === q) q = null;
    } else if (c === '"' || c === "'") q = c;
    else if (c === '(') depth++;
    else if (c === ')') depth--;
    else if (depth === 0 && s.startsWith(sep, k)) {
      out.push(s.slice(start, k).trim());
      start = k + sep.length;
      k += sep.length - 1;
    }
  }
  if (q || depth) drop('dsl quotes or brackets do not match');
  out.push(s.slice(start).trim());
  return out;
}
const str = (a) => {
  const m = a.match(/^"((?:[^"\\]|\\["'\\])*)"$|^'((?:[^'\\]|\\["'\\])*)'$/);
  if (!m) drop(`dsl value ${a.slice(0, 30)} (only quoted text with \\" \\' \\\\ escapes is supported)`);
  return (m[1] ?? m[2]).replace(/\\(["'\\])/g, '$1');
};
function dslPart(a) {
  const low = a.match(/^to_?lower\((\w+)\)$/);
  const name = low ? low[1] : a;
  if (!PART[name]) drop(`dsl part ${a}`);
  return { part: PART[name], ci: !!low };
}

/** One DSL condition → { status } or { neg, m: matcher }. */
function dslAtom(src) {
  let s = src.trim();
  let neg = false;
  if (s.startsWith('!')) {
    neg = true;
    s = s.slice(1).trim();
  }
  const st = s.match(/^status_code\s*==\s*(\d{3})$/);
  if (st && !neg) return { status: [Number(st[1])] };
  const call = s.match(/^(contains|contains_all|contains_any|regex)\((.*)\)$/s);
  if (!call) drop(`dsl "${src.slice(0, 60)}"`);
  const args = splitTop(call[2], ',');
  if (call[1] === 'regex') {
    if (args.length !== 2) drop('dsl regex() with extra arguments');
    const { part, ci } = dslPart(args[1]);
    if (ci) drop('dsl regex() on lower-cased text');
    return { neg, m: { part, regex: [goRegex(str(args[0]))], condition: 'or' } };
  }
  const { part, ci } = dslPart(args[0]);
  const words = args.slice(1).map(str);
  if (!words.length) drop('dsl contains() without text');
  return { neg, m: { part, words: ci ? words.map((w) => w.toLowerCase()) : words, condition: call[1] === 'contains_any' ? 'or' : 'and', ...(ci ? { case_insensitive: true } : {}) } };
}

// Alternatives (|| or an "or" list): all status codes, or positive checks of which one must hold.
function dslAny(alts) {
  const atoms = alts.map(dslAtom);
  if (atoms.every((a) => a.status)) return { status: atoms.flatMap((a) => a.status) };
  if (atoms.some((a) => a.status || a.neg)) drop('dsl "or" mixes status or "not" checks with text checks');
  return atoms.length === 1 ? atoms[0] : { anyOf: atoms.map((a) => a.m) };
}

function dslMatcher(m) {
  if (m.negative) drop('negative dsl matcher');
  const lines = (m.dsl || []).map(String);
  if (!lines.length) drop('empty dsl');
  if ((m.condition || 'or') === 'or' && lines.length > 1) {
    if (lines.some((l) => splitTop(l, '&&').length > 1)) drop('dsl "&&" inside an "or" list');
    return [dslAny(lines.flatMap((l) => splitTop(l, '||')))];
  }
  return lines.flatMap((l) => splitTop(l, '&&')).map((c) => (splitTop(c, '||').length > 1 ? dslAny(splitTop(c, '||')) : dslAtom(c)));
}

// ---------- matchers ----------
function matcher(m) {
  for (const k of Object.keys(m)) if (!MATCHER_KEYS.has(k)) drop(`matcher option "${k}"`);
  const neg = !!m.negative;
  const part = m.part === undefined ? 'body' : PART[m.part];
  if (!part) drop(`matcher part "${m.part}"`);
  const condition = m.condition === 'and' ? 'and' : 'or';
  const ci = !!m['case-insensitive'];
  switch (m.type) {
    case 'status':
      if (neg) drop('negative status matcher');
      return [{ status: (m.status || []).map(Number) }];
    case 'word': {
      const words = (m.words || []).map(String);
      if (!words.length) drop('word matcher without words');
      return [{ neg, m: { part, words: ci ? words.map((w) => w.toLowerCase()) : words, condition, ...(ci ? { case_insensitive: true } : {}) } }];
    }
    case 'regex':
      if (ci) drop('case-insensitive regex matcher');
      if (!(m.regex || []).length) drop('regex matcher without patterns');
      return [{ neg, m: { part, regex: m.regex.map(goRegex), condition } }];
    case 'binary': {
      if (part !== 'body') drop('binary matcher outside the body');
      const hex = (m.binary || []).map((x) => String(x).toLowerCase());
      if (!hex.length || hex.some((x) => !/^([0-9a-f]{2})+$/.test(x))) drop('binary matcher is not hex');
      return [{ neg, m: { part: 'body', binary: hex, condition } }];
    }
    case 'dsl':
      return dslMatcher(m);
    default:
      drop(`matcher type "${m.type}"`);
  }
}

// ---------- requests ----------
function rawRequest(raw) {
  const [head, ...rest] = String(raw).replace(/\r\n?/g, '\n').trim().split('\n\n');
  if (rest.join('').trim()) drop('raw request with a body');
  const [first, ...headers] = head.split('\n').map((l) => l.trim());
  const m = first.match(/^GET\s+(\S+)\s+HTTP\/1\.[01]$/);
  if (!m) drop('raw request is not a plain GET');
  let accept = null;
  for (const h of headers) {
    const [k, ...v] = h.split(':');
    if (!RAW_HEADERS.test(k.trim())) drop(`raw request header "${k.trim()}"`);
    if (/^host$/i.test(k.trim()) && !/^\s*\{\{Hostname\}\}\s*$/.test(v.join(':'))) drop('raw request to another host');
    if (/^accept$/i.test(k.trim())) accept = v.join(':').trim();
  }
  return { path: m[1], accept };
}

function cleanPath(p, home) {
  const s = String(p).replace(/^\{\{(?:BaseURL|RootURL)\}\}/, '');
  if (s === String(p) && !s.startsWith('/')) drop(`path "${s}" does not start at the site`);
  if (/\{\{|\}\}/.test(s)) drop(`path uses variables (${s})`);
  const path = s || '/';
  if (!path.startsWith('/')) drop(`path "${path}"`);
  if (BYPASS.test(path.replace(/^\//, ''))) drop(`path trick in ${path}`);
  if (path === '/' && !home) drop('only checks the home page');
  return path;
}

/** One nuclei template (already parsed) → a GoLive probe. Throws Drop with the reason. */
export function convertTemplate(doc, src, { home = false } = {}) {
  if (!doc || typeof doc !== 'object') drop('not a template');
  for (const k of Object.keys(doc)) if (!TEMPLATE_KEYS.has(k)) drop(k === 'flow' ? 'uses flow' : `uses "${k}"`);
  if (!Array.isArray(doc.http)) drop('not an http template');
  if (doc.http.length !== 1) drop('needs more than one step');
  const r = doc.http[0];
  for (const k of Object.keys(r)) if (!REQUEST_KEYS.has(k)) drop(k === 'req-condition' ? 'needs more than one step' : `request option "${k}"`);
  if ((r.method || 'GET') !== 'GET') drop(`method ${r.method}`);
  let accept = null;
  if (r.headers) {
    for (const [k, v] of Object.entries(r.headers)) {
      if (/^range$/i.test(k)) continue; // GoLive reads only the first 64 KB anyway
      if (!/^accept$/i.test(k)) drop(`custom header "${k}"`);
      accept = String(v);
    }
  }

  let paths;
  if (r.raw) {
    if (r.path) drop('both path and raw');
    const reqs = r.raw.map(rawRequest);
    if (new Set(reqs.map((x) => x.accept)).size > 1) drop('raw requests with different Accept headers');
    accept = reqs[0].accept;
    paths = reqs.map((x) => x.path);
  } else paths = (r.path || []).map(String);
  if (!paths.length) drop('no path');

  if (r.payloads) {
    // Only one list of plain paths, used only inside the path: the same as listing the paths.
    const vars = Object.entries(r.payloads);
    if (vars.length !== 1) drop('payloads with more than one variable');
    const [name, values] = vars[0];
    if (!Array.isArray(values)) drop('payloads from a word-list file');
    if (r.raw || paths.some((p) => !p.includes(`{{${name}}}`))) drop('payloads outside the path');
    if (r.attack && !['batteringram', 'sniper'].includes(r.attack)) drop(`attack "${r.attack}"`);
    paths = paths.flatMap((p) => values.map((v) => p.split(`{{${name}}}`).join(String(v))));
    paths = paths.filter((p) => !/\{\{(?!BaseURL|RootURL)/.test(p)); // drop the /.env.{{DN}} kind
  } else if (r.attack) drop('attack without payloads');

  paths = [...new Set(paths.map((p) => {
    if (r.raw) {
      if (!p.startsWith('/') || /\{\{/.test(p)) drop(`raw path ${p}`);
      if (BYPASS.test(p.slice(1))) drop(`path trick in ${p}`);
      if (p === '/' && !home) drop('only checks the home page');
      return p;
    }
    return cleanPath(p, home);
  }))];

  // Each matcher becomes a list of checks that must all hold (a dsl line can hold several).
  const groups = (r.matchers || []).map(matcher);
  if (!groups.length) drop('no matchers');
  const cond = r['matchers-condition'] === 'and' || groups.length === 1 ? 'and' : 'or';
  if (cond === 'or' && groups.some((g) => g.length > 1)) drop('dsl "&&" inside "or" matchers');
  const items = groups.flat();
  let status = null;
  const all = [];
  const any = [];
  const none = [];
  const bodyish = (m) => m.part === 'body' || m.part === 'all';
  if (cond === 'and') {
    for (const it of items) {
      if (it.status) status = status ? status.filter((s) => it.status.includes(s)) : [...new Set(it.status)];
      else if (it.anyOf) {
        if (any.length) drop('more than one "or" group');
        any.push(...it.anyOf);
      } else (it.neg ? none : all).push(it.m);
    }
  } else {
    if (items.some((it) => it.status)) drop('"or" with a status matcher (any page with that status would match)');
    if (items.some((it) => it.neg)) drop('"or" with a negative matcher');
    any.push(...items.flatMap((it) => it.anyOf || [it.m]));
  }
  if (status && !status.length) drop('status matchers never agree');
  // The page content must be checked: by a required matcher, or by every one of the alternatives.
  if (!all.some(bodyish) && !(any.length && any.every(bodyish))) drop('no check on the page content (status or headers only)');

  const follow = !!(r.redirects || r['host-redirects']);
  return {
    id: String(doc.id),
    src,
    name: String(doc.info?.name || doc.id),
    level: LEVEL[String(doc.info?.severity || 'unknown').toLowerCase()] || 'low',
    paths,
    status: status || [200],
    all,
    any,
    none,
    ...(accept ? { accept } : {}),
    ...(follow ? { follow: Math.min(Number(r['max-redirects']) || 3, 3) } : {}),
  };
}

// ---------- paths GoLive already checks ----------
function gitShow(ref) {
  try {
    return execFileSync('git', ['show', ref], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  } catch {
    return null;
  }
}
/** Paths already probed by files.js (and doors.js) on main, so the pack never asks twice. */
export function knownPaths() {
  const out = new Set();
  for (const f of ['src/checks/files.js', 'src/checks/doors.js']) {
    const text = gitShow(`main:${f}`) ?? readFileSync(join(ROOT, f), 'utf8');
    for (const m of text.matchAll(/^\s*\[\s*'(\/[^']*)'\s*,/gm)) out.add(m[1]);
    for (const list of text.matchAll(/^const (?:API_DOCS|ADMIN_LOGINS) = \[([^\]]*)\]/gm)) for (const m of list[1].matchAll(/'(\/[^']*)'/g)) out.add(m[1]);
  }
  return out;
}

// ---------- build ----------
function gitInfo(dir, tagArg) {
  const git = (...a) => {
    try {
      return execFileSync('git', a, { cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    } catch {
      return null;
    }
  };
  return { tag: git('describe', '--tags', '--exact-match') || tagArg || null, commit: git('rev-parse', 'HEAD'), date: git('log', '-1', '--format=%cs') };
}

export function build({ templates, allowlist, tag, log = console.log }) {
  const known = knownPaths();
  const probes = [];
  const dropped = [];
  const ids = new Set();
  for (const entry of allowlist.probes) {
    const { src } = entry;
    const file = join(templates, src);
    if (!existsSync(file)) throw new Error(`Allowlisted template not found in the clone: ${src}`);
    for (const k of ['tier', 'cat', 'why', 'fix']) if (!entry[k]) throw new Error(`${src}: allowlist entry needs "${k}"`);
    try {
      const p = convertTemplate(parseYaml(readFileSync(file, 'utf8')), src, { home: !!(entry.home || entry.at) });
      const pick = (list) => {
        const extra = list.filter((x) => !p.paths.includes(x));
        if (extra.length) throw new Error(`${src}: allowlist paths not in the template: ${extra.join(', ')}`);
        const dupes = list.filter((x) => known.has(x));
        if (dupes.length) log(`  - ${src}: skipped ${dupes.join(', ')} (already in files.js / doors.js)`);
        return list.filter((x) => !known.has(x));
      };
      let paths;
      if (entry.at) {
        // The template checks whatever address it is given (the home page); point it at these paths.
        if (p.paths.length !== 1 || p.paths[0] !== '/') throw new Error(`${src}: "at" only works for templates that check the home page`);
        paths = entry.at;
      } else paths = pick(entry.paths || p.paths);
      if (!paths.length) drop('every path is already checked by files.js / doors.js');
      // fullPaths: more of the template's paths, as a second probe that runs only with --exposures full.
      const variants = [[p.id, paths, !!entry.full], ...(entry.fullPaths ? [[`${p.id}-full`, pick(entry.fullPaths), true]] : [])];
      for (const [id, list, full] of variants) {
        if (!list.length) continue;
        if (ids.has(id)) throw new Error(`Duplicate probe id ${id}`);
        ids.add(id);
        probes.push({
          id,
          src,
          name: entry.name || p.name,
          tier: entry.tier,
          cat: entry.cat,
          level: entry.level || p.level,
          stack: entry.stack || null,
          full,
          ...(entry.expect ? { expect: entry.expect } : {}), // else GoLive judges each path by its file type
          paths: list,
          status: p.status,
          all: p.all,
          any: p.any,
          none: p.none,
          ...(p.accept ? { accept: p.accept } : {}),
          ...(p.follow ? { follow: p.follow } : {}),
          ...(entry.at ? { retarget: true } : {}),
          why: entry.why,
          fix: entry.fix,
        });
      }
    } catch (e) {
      if (!(e instanceof Drop) && !(e instanceof YamlError)) throw e;
      dropped.push({ src, reason: e.message });
      log(`  ✘ dropped ${src}: ${e.message}`);
    }
  }
  const info = gitInfo(templates, tag);
  return {
    source: 'https://github.com/projectdiscovery/nuclei-templates',
    license: 'MIT, Copyright (c) 2025 ProjectDiscovery, Inc. A converted subset: see data/NOTICE-nuclei-templates.md',
    templates: info,
    note: 'Generated by scripts/build-exposures.mjs from scripts/exposures-allowlist.json. Matchers come from the templates; names, why and fix text are GoLive\'s own. Do not edit by hand.',
    probes,
    dropped,
  };
}

function walk(dir) {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? walk(p) : n.endsWith('.yaml') ? [p] : [];
  });
}

/** Convert every template under some folders and count the reasons for dropping them. */
export function survey(templates, dirs) {
  const reasons = {};
  const ok = [];
  let total = 0;
  for (const d of dirs) {
    for (const f of walk(join(templates, d))) {
      total++;
      const src = relative(templates, f);
      try {
        const p = convertTemplate(parseYaml(readFileSync(f, 'utf8')), src);
        ok.push(p);
      } catch (e) {
        const k = e.message.replace(/"[^"]*"|\([^)]*\)|\/\S+/g, '…').replace(/^line \d+: /, 'yaml: ');
        (reasons[k] ||= []).push(src);
      }
    }
  }
  return { total, ok, reasons };
}

function main(argv) {
  const arg = (name) => {
    const k = argv.indexOf(name);
    return k >= 0 ? argv[k + 1] : undefined;
  };
  const templates = arg('--templates') || process.env.NUCLEI_TEMPLATES;
  if (!templates || !existsSync(join(templates, 'http'))) {
    console.error('Give the nuclei-templates folder: --templates <dir> (or NUCLEI_TEMPLATES=<dir>)');
    return 2;
  }
  if (argv.includes('--survey')) {
    const dirs = argv.slice(argv.indexOf('--survey') + 1).filter((x) => !x.startsWith('--'));
    const s = survey(templates, dirs.length ? dirs : ['http/exposures']);
    console.log(`${s.total} templates, ${s.ok.length} convert, ${s.total - s.ok.length} dropped`);
    for (const [k, v] of Object.entries(s.reasons).sort((a, b) => b[1].length - a[1].length)) console.log(`${String(v.length).padStart(5)}  ${k}`);
    if (argv.includes('--list')) for (const p of s.ok) console.log(`OK ${p.src} ${p.paths.join(' ')}`);
    return 0;
  }
  const allowlist = JSON.parse(readFileSync(join(ROOT, 'scripts/exposures-allowlist.json'), 'utf8'));
  const out = arg('--out') || join(ROOT, 'data/exposures.json');
  const data = build({ templates, allowlist, tag: arg('--tag') });
  writeFileSync(out, `${JSON.stringify(data, null, 1)}\n`);
  const by = (k) => {
    const n = {};
    for (const p of data.probes) n[p[k]] = (n[p[k]] || 0) + 1;
    return Object.entries(n).map(([t, c]) => `${t}: ${c}`).join(', ');
  };
  console.log(`Wrote ${relative(process.cwd(), out)}: ${data.probes.length} probes (${by('tier')}), ${data.dropped.length} dropped. Templates ${data.templates.tag || '?'} @ ${String(data.templates.commit).slice(0, 12)}`);
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) process.exitCode = main(process.argv.slice(2));
