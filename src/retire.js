// Find JavaScript libraries and their versions from file content, script addresses and file
// hashes, with the detection patterns of retire.js (data/retire-extractors.json; retire.js is
// Copyright 2018 Erlend Oftedal, Apache License 2.0; converted by scripts/build-retire.mjs).
//
// Safety: some patterns have wide gaps like .{0,8000}. Each pattern only runs in a window
// around a fixed piece of text it must contain (found with indexOf first), and patterns
// without one only run on small files. Big files are skipped.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

const VERSION = '[0-9][0-9.a-z_\\-]+'; // what retire.js puts in place of §§version§§
const MAX_FILE = 3_000_000; // bytes of one file we look into
const MAX_UNANCHORED = 300_000; // patterns without a fixed piece run only on files this small
const MAX_WINDOW = 60_000;

// npm names for libraries where retire.js lists none (only names we are sure of).
const NPM = {
  'jquery-migrate': 'jquery-migrate', 'jquery-validation': 'jquery-validation', 'jquery-mobile': 'jquery-mobile',
  'jquery.terminal': 'jquery.terminal', 'jquery-deparam': 'jquery-deparam', 'tableexport.jquery.plugin': 'tableexport.jquery.plugin',
  knockout: 'knockout', swfobject: 'swfobject', ember: 'ember-source', dojo: 'dojo', dojox: 'dojox', '@angular/core': '@angular/core',
  handlebars: 'handlebars', plupload: 'plupload', react: 'react', 'react-dom': 'react-dom', 'react-is': 'react-is', scheduler: 'scheduler',
  bootstrap: 'bootstrap', 'bootstrap-select': 'bootstrap-select', ckeditor: 'ckeditor4', ckeditor5: 'ckeditor5', vue: 'vue', svelte: 'svelte',
  axios: 'axios', 'markdown-it': 'markdown-it', jszip: 'jszip', 'chart.js': 'chart.js', highcharts: 'highcharts', select2: 'select2',
  'blueimp-file-upload': 'blueimp-file-upload', c3: 'c3', lodash: 'lodash', 'ua-parser-js': 'ua-parser-js', mathjax: 'mathjax',
  pdfobject: 'pdfobject', marked: 'marked', alpinejs: 'alpinejs', echarts: 'echarts', zrender: 'zrender', d3: 'd3', 'video.js': 'video.js',
  swiper: 'swiper', 'es-toolkit': 'es-toolkit',
};

/**
 * The longest piece of plain text that every match of a regular expression must contain,
 * or '' when there is none we can be sure of (alternatives, groups and optional parts are skipped).
 */
export function longestLiteral(src) {
  let best = '';
  let run = '';
  const flush = () => {
    if (run.length > best.length) best = run;
    run = '';
  };
  const skip = (i, open, close) => {
    let depth = 0;
    for (let j = i; j < src.length; j++) {
      if (src[j] === '\\') j++;
      else if (open === '(' && src[j] === '[') j = skip(j, '[', ']');
      else if (src[j] === open && (open === '(' || depth === 0)) depth++;
      else if (src[j] === close) {
        depth--;
        if (depth === 0) return j;
      }
    }
    return src.length;
  };
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === '\\') {
      const n = src[++i];
      if (n === undefined) break;
      if (/[dDwWsSbBnrtfv0-9xuckp]/.test(n)) {
        flush();
        if (n === 'x') i += 2;
        if (n === 'u') i += 4;
        continue;
      }
      run += n;
      continue;
    }
    if (c === '[') {
      flush();
      i = skip(i, '[', ']');
      continue;
    }
    if (c === '(') {
      flush();
      i = skip(i, '(', ')');
      continue;
    }
    if (c === '|') return ''; // alternatives at the top: no single fixed piece
    if (c === '{' && /^\{\d*,?\d*\}/.test(src.slice(i))) {
      const atLeastOne = /^\{[1-9]/.test(src.slice(i));
      if (!atLeastOne) run = run.slice(0, -1);
      flush();
      i = src.indexOf('}', i);
      if (src[i + 1] === '?') i++;
      continue;
    }
    if (c === '*' || c === '?') {
      run = run.slice(0, -1);
      flush();
      if (src[i + 1] === '?') i++;
      continue;
    }
    if (c === '+') {
      flush();
      if (src[i + 1] === '?') i++;
      continue;
    }
    if ('.^$)'.includes(c)) {
      flush();
      continue;
    }
    run += c;
  }
  flush();
  return best;
}

/** How far around the fixed piece a match can reach: the sum of the gaps, plus room. */
function windowFor(src) {
  if (/(?:\.|\]|\))[*+]/.test(src) || /\{\d+,\}/.test(src)) return MAX_WINDOW;
  let sum = 0;
  for (const m of src.matchAll(/\{(\d+)(?:,(\d+))?\}/g)) sum += Number(m[2] ?? m[1]);
  return Math.min(MAX_WINDOW, sum + 4000);
}

function pattern(raw) {
  const src = raw.split('§§version§§').join(VERSION);
  try {
    return {
      re: new RegExp(src, 'g'),
      literal: longestLiteral(raw.split('§§version§§').join('(V)')),
      window: windowFor(src),
      banner: /^(?:\/\\\*|\\\*|\/\/)/.test(raw), // a comment at the top of the file: "/*! jQuery v3.7.1"
    };
  } catch {
    return null;
  }
}

function replacePattern(raw) {
  const m = /^\/(.*[^\\])\/([^/]+)\/$/.exec(raw);
  if (!m) return null;
  const p = pattern(m[1]);
  return p && { ...p, replace: m[2], single: new RegExp(m[1].split('§§version§§').join(VERSION)) };
}

let LIBS = null;
/** The compiled patterns (loaded once). Empty if the data file is missing. */
export function retireLibraries() {
  if (LIBS) return LIBS;
  let data;
  try {
    data = JSON.parse(readFileSync(new URL('../data/retire-extractors.json', import.meta.url), 'utf8'));
  } catch {
    LIBS = [];
    return LIBS;
  }
  LIBS = Object.entries(data.libraries).map(([name, lib]) => ({
    name,
    npm: lib.npm || NPM[name] || null,
    eol: lib.eol || [],
    hashes: lib.hashes || {},
    uri: (lib.uri || []).map(pattern).filter(Boolean),
    filename: (lib.filename || []).map((r) => pattern(`^${r}$`)).filter(Boolean),
    content: (lib.filecontent || []).map(pattern).filter(Boolean),
    replace: (lib.filecontentreplace || []).map(replacePattern).filter(Boolean),
  }));
  return LIBS;
}

/** Clean a version: drop ".min", and refuse bundler hashes (7+ hex characters) posing as versions. */
export function cleanVersion(v) {
  const s = String(v || '').replace(/(\.|-)min$/, '');
  if (!/\d/.test(s) || /^[0-9a-f]{7,}$/.test(s)) return null;
  return s;
}

function matchAll(p, text, max = 5) {
  const out = [];
  p.re.lastIndex = 0;
  let m;
  while (out.length < max && (m = p.re.exec(text))) {
    if (p.replace) out.push(m[0].replace(p.single, p.replace));
    else if (m[1]) out.push(m[1]);
    if (m[0].length === 0) p.re.lastIndex++;
  }
  return out;
}

/** Run a content pattern only around the places its fixed piece appears. */
export function runPattern(p, text) {
  if (p.literal.length < 4) return text.length <= MAX_UNANCHORED ? matchAll(p, text) : [];
  const spans = [];
  for (let idx = text.indexOf(p.literal), n = 0; idx >= 0 && n < 10; idx = text.indexOf(p.literal, idx + p.literal.length), n++) {
    const s = [Math.max(0, idx - p.window), Math.min(text.length, idx + p.literal.length + p.window)];
    const last = spans[spans.length - 1];
    if (last && s[0] <= last[1]) last[1] = s[1];
    else spans.push(s);
  }
  return spans.flatMap(([a, b]) => matchAll(p, text.slice(a, b)));
}

/**
 * Libraries in one file (or just a script address, when text is empty).
 * Returns [{ name, npm, version, how, probable }]. how: address, file name, hash, banner, code.
 */
export function detectLibraries({ url = '', text = '' }) {
  const found = [];
  const add = (lib, version, how) => {
    const v = cleanVersion(version);
    if (!v || found.some((f) => f.name === lib.name && f.version === v)) return;
    found.push({ name: lib.name, npm: lib.npm, version: v, how, probable: how === 'code' });
  };
  const libs = retireLibraries();
  const file = url.split(/[?#]/)[0].split('/').pop() || '';
  for (const lib of libs) {
    for (const p of lib.uri) for (const v of matchAll(p, url, 1)) add(lib, v, 'address');
    for (const p of lib.filename) for (const v of matchAll(p, file, 1)) add(lib, v, 'file name');
  }
  if (!text || text.length > MAX_FILE) return found;
  const normal = text.replace(/\r\n?/g, '\n');
  const sha1 = createHash('sha1').update(normal).digest('hex');
  for (const lib of libs) if (lib.hashes[sha1]) add(lib, lib.hashes[sha1], 'hash');
  // Version banners first; the wider code patterns only for libraries without a banner.
  for (const lib of libs) for (const p of lib.content) if (p.banner) for (const v of runPattern(p, normal)) add(lib, v, 'banner');
  for (const lib of libs) {
    if (found.some((f) => f.name === lib.name)) continue;
    for (const p of lib.content) if (!p.banner) for (const v of runPattern(p, normal)) add(lib, v, 'code');
    if (found.some((f) => f.name === lib.name)) continue;
    for (const p of lib.replace) for (const v of runPattern(p, normal)) add(lib, v, 'code');
  }
  return found;
}

const parts = (v) => String(v).split(/[.-]/).map((x) => parseInt(x, 10) || 0);
function cmp(a, b) {
  const pa = parts(a);
  const pb = parts(b);
  for (let i = 0; i < Math.max(pa.length, pb.length, 3); i++) if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) < (pb[i] || 0) ? -1 : 1;
  return 0;
}

/** retire.js end-of-life note (CWE-1104) for this version, or null. */
export function endOfLife(name, version) {
  const lib = retireLibraries().find((l) => l.name === name);
  for (const e of lib?.eol || []) {
    for (const r of e.ranges) {
      if ((r.excludes || []).includes(version)) continue;
      if (r.below && cmp(version, r.below) >= 0) continue;
      if (r.atOrAbove && cmp(version, r.atOrAbove) < 0) continue;
      return e.summary;
    }
  }
  return null;
}
