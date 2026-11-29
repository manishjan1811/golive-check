// A small, strict reader for the YAML that nuclei templates use: block maps and lists, plain /
// 'single' / "double" quoted text, | block text, one-line [flow, lists] and comments. It throws on
// anything else (anchors, tags, flow maps, > text, tabs, duplicate keys…), so a template it cannot
// read is dropped by the build instead of being read wrongly. Checked against Ruby's YAML parser on
// 4,479 templates (exposures, misconfiguration, exposed-panels, technologies): identical output.

export class YamlError extends Error {}

const ESCAPES = { 0: '\0', a: '\x07', b: '\b', t: '\t', n: '\n', v: '\v', f: '\f', r: '\r', e: '\x1b', ' ': ' ', '"': '"', '/': '/', '\\': '\\', N: '\x85', _: '\xa0' };
const HEX = { x: 2, u: 4, U: 8 };
const DASH = /^-(\s|$)/;

export function parseYaml(src) {
  const lines = String(src).replace(/\r\n?/g, '\n').split('\n');
  let i = 0;
  const fail = (msg) => {
    throw new YamlError(`line ${i + 1}: ${msg}`);
  };
  const blank = (l) => /^\s*(#.*)?$/.test(l);
  const empty = (l) => /^\s*$/.test(l);
  const indentOf = (l) => {
    const n = l.match(/^ */)[0].length;
    if (l[n] === '\t') fail('tab used for indentation');
    return n;
  };
  const skipBlank = () => {
    while (i < lines.length && blank(lines[i])) i++;
    return i < lines.length;
  };
  const stripComment = (s) => s.replace(/(^|\s)#.*$/, '').trim();

  // Plain text: numbers, booleans and null become JS values; the rest stays a string.
  const plain = (s) => {
    if (/^[&*!%@`|>{]/.test(s) || /^[?:-](\s|$)/.test(s)) fail(`unsupported value "${s.slice(0, 20)}"`);
    if (/:(\s|$)/.test(s)) fail('a value contains ": " (would be a map)');
    if (s === '~' || s === 'null') return null;
    if (s === 'true' || s === 'false') return s === 'true';
    return /^-?(0|[1-9]\d*)(\.\d+)?$/.test(s) ? Number(s) : s;
  };

  // Quoted text starting at text[0]; it may go on over the next lines. Returns [value, rest of line].
  function quoted(text) {
    const q = text[0];
    let buf = '';
    let s = text.slice(1);
    for (;;) {
      let j = 0;
      let joined = false;
      while (j < s.length) {
        const c = s[j];
        if (c === q && q === "'" && s[j + 1] === "'") {
          buf += "'";
          j += 2;
        } else if (c === q) return [buf, s.slice(j + 1)];
        else if (c === '\\' && q === '"') {
          const e = s[j + 1];
          if (e === undefined) {
            joined = true; // "\" at the end of a line: join without a space
            break;
          } else if (e in ESCAPES) buf += ESCAPES[e];
          else if (HEX[e]) {
            const hex = s.slice(j + 2, j + 2 + HEX[e]);
            if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length !== HEX[e]) fail('bad \\x / \\u escape');
            buf += String.fromCodePoint(parseInt(hex, 16));
            j += HEX[e];
          } else fail(`unknown escape \\${e}`);
          j += 2;
        } else {
          buf += c;
          j++;
        }
      }
      // Goes on to the next line: one line break becomes a space, each blank line a \n.
      if (!joined) buf = buf.replace(/[ \t]+$/, '');
      let breaks = 0;
      for (i++; i < lines.length && empty(lines[i]); i++) breaks++;
      if (i >= lines.length) fail('quoted text is never closed');
      if (!joined) buf += breaks ? '\n'.repeat(breaks) : ' ';
      s = lines[i].replace(/^\s+/, '');
    }
  }

  // A | block. `parent` is the indent of the key or "-" that owns it.
  function literal(header, parent) {
    const m = header.match(/^\|([+-]?)$/);
    if (!m) fail(`unsupported block header "${header}"`);
    const body = [];
    let indent = null;
    for (i++; i < lines.length; i++) {
      if (empty(lines[i])) {
        body.push('');
        continue;
      }
      const n = indentOf(lines[i]);
      if (n <= parent) break;
      indent ??= n;
      if (n < indent) fail('block text is less indented than its first line');
      body.push(lines[i].slice(indent));
    }
    let end = body.length;
    while (end > 0 && body[end - 1] === '') end--;
    const text = body.slice(0, end).join('\n');
    if (m[1] === '-') return text;
    if (m[1] === '+') return `${text}\n${'\n'.repeat(body.length - end)}`;
    return end ? `${text}\n` : '';
  }

  function flowList(text) {
    const close = text.lastIndexOf(']');
    if (close < 0) fail('a [list] must close on the same line');
    if (stripComment(text.slice(close + 1))) fail('text after a [list]');
    const out = [];
    let s = text.slice(1, close).trim();
    while (s) {
      if (s[0] === '"' || s[0] === "'") {
        const save = i;
        const [v, rest] = quoted(s);
        if (i !== save) fail('a quoted item in a [list] spans lines');
        out.push(v);
        s = rest.trim();
      } else {
        const k = s.includes(',') ? s.indexOf(',') : s.length;
        const item = s.slice(0, k).trim();
        if (/[[\]{}]/.test(item)) fail('nested [list] or {map} in a [list]');
        out.push(plain(item));
        s = s.slice(k);
      }
      if (s.startsWith(',')) s = s.slice(1).trim();
      else if (s) fail('expected "," in a [list]');
    }
    return out;
  }

  // The value after "key:" or "- ". `parent` = indent of that key or dash.
  function value(rest, parent, inMap) {
    const t = rest.trim();
    if (t === '' || t.startsWith('#')) {
      i++;
      if (!skipBlank()) return null;
      const n = indentOf(lines[i]);
      const next = lines[i].slice(n);
      if (n > parent) return DASH.test(next) || splitKey(next) ? block(n) : value(next, parent, false);
      return n === parent && inMap && DASH.test(next) ? list(n) : null;
    }
    if (t[0] === '|') return literal(stripComment(t), parent);
    let v;
    if (t[0] === '[') v = flowList(t);
    else if (t[0] === '"' || t[0] === "'") {
      const [q, after] = quoted(t);
      if (stripComment(after)) fail('text after a quoted value');
      v = q;
    } else if (t === '{}') v = {};
    else {
      // Plain text may go on over more-indented lines (joined with spaces).
      let s = stripComment(t);
      for (i++; i < lines.length && !blank(lines[i]) && indentOf(lines[i]) > parent; i++) s += ` ${stripComment(lines[i].trim())}`;
      return plain(s);
    }
    i++;
    return v;
  }

  // Split "key: rest", or null if the line is not a map entry.
  function splitKey(text) {
    if (text[0] === '"' || text[0] === "'") {
      const save = i;
      const [k, after] = quoted(text);
      if (i !== save) {
        i = save; // quoted text over several lines is a value, never a key
        return null;
      }
      const m = after.match(/^\s*:(\s|$)/);
      return m ? [k, after.slice(m[0].length)] : null;
    }
    const m = text.match(/^([^\s#'"[\]{},][^#]*?)\s*:(\s|$)/);
    return m ? [m[1], text.slice(m[0].length)] : null;
  }

  function map(indent) {
    const out = {};
    while (skipBlank()) {
      const n = indentOf(lines[i]);
      const text = lines[i].slice(n);
      if (n < indent || (n === indent && DASH.test(text))) break;
      if (n > indent) fail('unexpected indent');
      if (/^(---|\.\.\.)/.test(text)) fail('more than one document');
      const kv = splitKey(text) || fail('expected "key: value"');
      if (Object.hasOwn(out, kv[0])) fail(`duplicate key "${kv[0]}"`);
      if (kv[0] === '<<') fail('merge keys are not supported');
      out[kv[0]] = value(kv[1], n, true);
    }
    return out;
  }

  function list(indent) {
    const out = [];
    while (skipBlank()) {
      const n = indentOf(lines[i]);
      const text = lines[i].slice(n);
      if (n < indent || (n === indent && !DASH.test(text))) break;
      if (n > indent) fail('unexpected indent');
      const rest = text.slice(1);
      const t = rest.trimStart();
      if (DASH.test(t)) fail('a list inside a list on one line');
      if (t && !t.startsWith('#') && splitKey(t)) {
        // "- key: value": a map whose keys line up with the first key.
        const col = n + 1 + rest.length - t.length;
        lines[i] = ' '.repeat(col) + t;
        out.push(map(col));
      } else out.push(value(rest, n, false));
    }
    return out;
  }

  const block = (indent) => (DASH.test(lines[i].slice(indent)) ? list(indent) : map(indent));

  if (!skipBlank()) return null;
  if (lines[i].startsWith('---')) fail('document markers are not supported');
  if (indentOf(lines[i]) !== 0) fail('the document must start at column 0');
  const doc = block(0);
  if (skipBlank()) fail('unexpected text');
  return doc;
}
