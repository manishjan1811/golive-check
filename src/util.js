import { readFileSync } from 'node:fs';

export const VERSION = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
).version;

export const REPO_URL = 'https://github.com/manishjan1811/golive-check';
export const NOTES = 'https://manishjan1811.github.io/vapt-notes';

// How bad a failed check is. "Must fix" blocks a launch.
export const LEVELS = ['critical', 'high', 'medium', 'low'];
export const WEIGHT = { critical: 10, high: 6, medium: 3, low: 1, info: 0 };
export const BUCKET = {
  critical: 'must',
  high: 'must',
  medium: 'should',
  low: 'nice',
};
export const BUCKET_LABEL = {
  must: 'Must fix before launch',
  should: 'Should fix',
  nice: 'Nice to have',
};

/** Most serious first; keeps the original order inside a level. */
export function sortByLevel(list) {
  return [...list].sort((a, b) => (WEIGHT[b.level] || 0) - (WEIGHT[a.level] || 0));
}

export function levelAtLeast(level, min) {
  if (min === 'none') return false;
  const order = ['low', 'medium', 'high', 'critical'];
  return order.indexOf(level) >= order.indexOf(min);
}

/** Show the start and end of a secret, never the whole value. */
export function mask(value) {
  const s = String(value);
  if (s.length <= 12) return `${s.slice(0, 4)}…`;
  if (s.length <= 24) return `${s.slice(0, 6)}…${s.slice(-2)}`;
  return `${s.slice(0, 10)}…${s.slice(-4)}`;
}

/** Run `fn` over `items` with at most `n` running at once. */
export async function pool(items, n, fn) {
  const out = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(n, items.length) }, async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i], i);
    }
  });
  await Promise.all(workers);
  return out;
}

const PRIVATE_V4 = /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0$)/;

export function isLocalHost(host) {
  const h = host.replace(/^\[|\]$/g, '').toLowerCase();
  return (
    h === 'localhost' ||
    h.endsWith('.localhost') ||
    h.endsWith('.local') ||
    h.endsWith('.test') ||
    h === '::1' ||
    PRIVATE_V4.test(h)
  );
}

const TWO_LEVEL_SUFFIX =
  /^(co|com|net|org|gov|ac|edu|gen|firm|ind|nic|res|ltd|plc|me)\.(in|uk|au|nz|jp|za|br|sg|my|ae|sa|pk|bd|id|th|il|tr|kr|np|lk|ng|ke|eg|mx|ar)$/;

// Hosting platforms where each customer gets their own subdomain (name.github.io).
// The customer's site is the subdomain, not the platform's domain.
const PLATFORM_SUFFIX =
  /\.(github\.io|gitlab\.io|vercel\.app|netlify\.app|pages\.dev|workers\.dev|web\.app|firebaseapp\.com|herokuapp\.com|onrender\.com|fly\.dev|railway\.app|deno\.dev|surge\.sh|glitch\.me|replit\.app|repl\.co|azurewebsites\.net|azurestaticapps\.net|appspot\.com|amplifyapp\.com|cloudfront\.net|blogspot\.com|wordpress\.com|wixsite\.com|myshopify\.com|squarespace\.com|webflow\.io|framer\.website|framer\.app|bitbucket\.io|ngrok-free\.app|ngrok\.io)$/i;

/** The hosting platform's domain if this is a platform subdomain (github.io), else null. */
export function platformSuffix(host) {
  const m = String(host).toLowerCase().match(PLATFORM_SUFFIX);
  return m ? m[1] : null;
}

/** example.com for www.example.com, example.co.in for shop.example.co.in, name.github.io for name.github.io. */
export function baseDomain(host) {
  const h = host.toLowerCase();
  if (/^[\d.]+$/.test(h) || h.includes(':')) return h;
  const parts = h.split('.');
  const platform = platformSuffix(h);
  if (platform) return parts.slice(-(platform.split('.').length + 1)).join('.');
  if (parts.length <= 2) return h;
  const lastTwo = parts.slice(-2).join('.');
  return TWO_LEVEL_SUFFIX.test(lastTwo) ? parts.slice(-3).join('.') : lastTwo;
}

export function sameSite(url, host) {
  try {
    return baseDomain(new URL(url).hostname) === baseDomain(host);
  } catch {
    return false;
  }
}

export function resolveUrl(ref, base) {
  try {
    const u = new URL(ref, base);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    u.hash = '';
    return u.href;
  } catch {
    return null;
  }
}

/** Path plus query, for short labels like /assets/index-4f2a.js */
export function shortPath(url) {
  try {
    const u = new URL(url);
    const p = u.pathname + u.search;
    return p.length > 70 ? `${p.slice(0, 40)}…${p.slice(-25)}` : p;
  } catch {
    return String(url);
  }
}

/** A short, single-line piece of text around a match. */
export function around(text, index, length, pad = 40) {
  const start = Math.max(0, index - pad);
  const end = Math.min(text.length, index + length + pad);
  const s = text.slice(start, end).replace(/\s+/g, ' ').trim();
  return (start > 0 ? '…' : '') + s + (end < text.length ? '…' : '');
}

export function plural(n, one, many = `${one}s`) {
  return `${n} ${n === 1 ? one : many}`;
}

export function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(0)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function formatDuration(ms) {
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`;
}

export function formatDate(d) {
  return d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
}

export function daysUntil(date, now = Date.now()) {
  return Math.floor((date.getTime() - now) / 86_400_000);
}

export function escapeHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
