#!/usr/bin/env node
// Build data/retire-extractors.json from a clone of retire.js (github.com/RetireJS/retire.js).
//
//   git clone --depth 1 https://github.com/RetireJS/retire.js /tmp/retire
//   node scripts/build-retire.mjs /tmp/retire
//
// Only the detection patterns are kept (filecontent, filecontentreplace, uri, filename,
// hashes), plus retire's npm name for each library and its end-of-life (CWE-1104) ranges.
// Known vulnerabilities come from osv.dev at scan time, not from retire.js.
//
// retire.js: Copyright 2018 Erlend Oftedal, Apache License 2.0. See THIRD_PARTY_NOTICES.md.
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';

const repo = process.argv[2];
if (!repo) {
  console.error('Usage: node scripts/build-retire.mjs <path to a retire.js clone>');
  process.exit(2);
}

const source = JSON.parse(readFileSync(join(repo, 'repository', 'jsrepository-master.json'), 'utf8'));
let commit = 'unknown';
try {
  commit = execFileSync('git', ['-C', repo, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
} catch {
  /* not a git clone */
}

const KEEP = ['filecontent', 'filecontentreplace', 'uri', 'filename', 'hashes'];
// Entries that are not libraries.
const SKIP = new Set(['retire-example', 'dont check']);

const libraries = {};
for (const [name, entry] of Object.entries(source)) {
  if (SKIP.has(name)) continue;
  const ex = entry.extractors || {};
  const out = {};
  if (entry.npmname) out.npm = entry.npmname;
  for (const k of KEEP) {
    const v = ex[k];
    if (Array.isArray(v) ? v.length : v && Object.keys(v).length) out[k] = v;
  }
  const eol = (entry.vulnerabilities || [])
    .filter((v) => (v.cwe || []).includes('CWE-1104'))
    .map((v) => ({ ranges: v.ranges || [], summary: v.summary || 'End of life' }));
  if (eol.length) out.eol = eol;
  if (KEEP.some((k) => out[k])) libraries[name] = out;
}

const data = {
  source: 'https://github.com/RetireJS/retire.js (repository/jsrepository-master.json)',
  commit,
  license: 'Apache-2.0',
  copyright: 'Copyright 2018 Erlend Oftedal',
  note: 'Converted by scripts/build-retire.mjs: only the detection patterns, npm names and end-of-life ranges are kept. "§§version§§" stands for a version number.',
  libraries,
};

mkdirSync(new URL('../data/', import.meta.url), { recursive: true });
const file = new URL('../data/retire-extractors.json', import.meta.url);
writeFileSync(file, `${JSON.stringify(data, null, 0)}\n`);
console.log(`Wrote ${Object.keys(libraries).length} libraries (${readFileSync(file).length} bytes) from retire.js ${commit.slice(0, 12)}`);
