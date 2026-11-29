// A small, forgiving HTML scanner. It does not build a tree: the checks only
// need start tags, their attributes, script bodies, the title and the visible text.

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', copy: '©', reg: '®' };

export function decode(s) {
  return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e) => {
    if (e[0] === '#') {
      const n = e[1].toLowerCase() === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return Number.isFinite(n) && n > 0 && n < 0x110000 ? String.fromCodePoint(n) : m;
    }
    return ENTITIES[e.toLowerCase()] ?? m;
  });
}

const ATTR = /([^\s"'>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

export function parseAttrs(s) {
  const attrs = {};
  if (!s) return attrs;
  for (const m of s.matchAll(ATTR)) {
    const k = m[1].toLowerCase();
    if (!(k in attrs)) attrs[k] = decode(m[2] ?? m[3] ?? m[4] ?? '');
  }
  return attrs;
}

const RAW = /<(script|style|template|textarea)\b((?:[^>"']|"[^"]*"|'[^']*')*)>([\s\S]*?)<\/\1\s*>/gi;
const TAG = /<([a-zA-Z][\w:-]*)((?:[^>"']|"[^"]*"|'[^']*')*)>/g;

export function parseHTML(html) {
  const source = String(html || '');
  const noComments = source.replace(/<!--[\s\S]*?-->/g, ' ');
  const scripts = [];
  const styles = [];
  const rest = noComments.replace(RAW, (m, name, attrStr, content) => {
    const n = name.toLowerCase();
    if (n === 'script') scripts.push({ attrs: parseAttrs(attrStr), content });
    else if (n === 'style') styles.push(content);
    return `<${name}${attrStr}></${name}>`;
  });

  const tags = [];
  for (const m of rest.matchAll(TAG)) {
    tags.push({ name: m[1].toLowerCase(), attrs: parseAttrs(m[2]) });
  }

  const titleMatch = rest.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? decode(titleMatch[1]).replace(/\s+/g, ' ').trim() : null;

  const bodyStart = rest.search(/<body\b/i);
  const bodyHtml = bodyStart >= 0 ? rest.slice(bodyStart) : rest.replace(/<head\b[\s\S]*?<\/head>/i, ' ');
  const text = decode(
    bodyHtml
      .replace(/<noscript\b[\s\S]*?<\/noscript>/gi, ' ')
      .replace(/<[^>]+>/g, ' '),
  )
    .replace(/\s+/g, ' ')
    .trim();

  return { html: source, tags, scripts, styles, title, text };
}

export function tagsNamed(doc, name) {
  return doc.tags.filter((t) => t.name === name);
}

/** Content of <meta name|property|http-equiv="key">, or null. */
export function meta(doc, key) {
  const k = key.toLowerCase();
  for (const t of doc.tags) {
    if (t.name !== 'meta') continue;
    const a = t.attrs;
    if ((a.name || '').toLowerCase() === k || (a.property || '').toLowerCase() === k || (a['http-equiv'] || '').toLowerCase() === k) {
      return a.content ?? '';
    }
  }
  return null;
}

/** <link rel="..."> tags whose rel list contains `rel`. */
export function links(doc, rel) {
  const r = rel.toLowerCase();
  return doc.tags.filter((t) => t.name === 'link' && (t.attrs.rel || '').toLowerCase().split(/\s+/).includes(r));
}

export function htmlTag(doc) {
  return doc.tags.find((t) => t.name === 'html') || { name: 'html', attrs: {} };
}
