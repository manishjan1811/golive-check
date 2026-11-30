import { VERSION, REPO_URL } from './util.js';

export const USER_AGENT = `golive-check/${VERSION} (+${REPO_URL})`;

const EMPTY = Buffer.alloc(0);

function errorText(e) {
  if (e?.name === 'TimeoutError' || e?.name === 'AbortError') return 'timed out';
  const c = e?.cause;
  const code = c?.code || '';
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') return 'domain not found (DNS)';
  if (code === 'ECONNREFUSED') return 'connection refused';
  if (code === 'ECONNRESET') return 'connection reset';
  if (code === 'CERT_HAS_EXPIRED') return 'certificate has expired';
  if (code === 'ERR_TLS_CERT_ALTNAME_INVALID') return 'certificate is for a different domain';
  if (code.includes('SELF_SIGNED')) return 'self-signed certificate';
  if (code === 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' || code === 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY')
    return 'certificate chain is incomplete';
  return c?.message || e?.message || String(e);
}

// Pages that firewalls and bot checks show instead of the real answer.
// A firewall / bot-check page, not a normal page behind one. Cloudflare adds a passive script
// (/cdn-cgi/challenge-platform/scripts/jsd/main.js) to ordinary pages; only the interactive
// challenge loads /cdn-cgi/challenge-platform/h/… or sets cf_chl_opt.
export const CHALLENGE = /Just a moment\.\.\.|cf-chl-|cf_chl_opt|challenge-platform\/h\/|Attention Required! \| Cloudflare|_Incapsula_Resource|Incapsula incident|Sucuri WebSite Firewall|Request blocked\.|AwsWafIntegration|DDoS protection by|Access Denied<\/h1>[\s\S]{0,200}Reference #/i;

export function isTlsError(message) {
  return /certificate|TLS|SSL/i.test(message || '');
}

/**
 * A small fetch wrapper: never follows redirects on its own, caps the body size,
 * times out, caches repeat requests and stops after `maxRequests`.
 */
export function createClient({ timeout = 15000, maxRequests = 250, userAgent = USER_AGENT } = {}) {
  let count = 0;
  const cache = new Map();
  const watchers = [];
  const tell = (r, method) => {
    for (const w of watchers) {
      try {
        w(r, method);
      } catch {
        /* a watcher must never break a request */
      }
    }
    return r;
  };
  const stats = { rateLimited: 0, retried: 0, challenged: 0, forbidden: 0, timeouts: 0, failed: 0 };

  async function send(url, opts) {
    const { method = 'GET', headers = {}, body, maxBytes = 2_000_000, timeout: t = timeout } = opts;
    if (count >= maxRequests) {
      return { url, status: 0, error: 'request limit reached', headers: {}, cookies: [], buf: EMPTY, text: '' };
    }
    count++;
    const started = Date.now();
    try {
      const res = await fetch(url, {
        method,
        body,
        redirect: 'manual',
        headers: {
          'user-agent': userAgent,
          'accept-encoding': 'br, gzip, deflate',
          accept: '*/*',
          ...headers,
        },
        signal: AbortSignal.timeout(t),
      });
      const ttfb = Date.now() - started;
      const h = {};
      res.headers.forEach((v, k) => {
        h[k] = v;
      });
      const cookies = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
      const chunks = [];
      let size = 0;
      let truncated = false;
      if (method !== 'HEAD' && res.body) {
        const reader = res.body.getReader();
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          chunks.push(value);
          size += value.length;
          if (size >= maxBytes) {
            truncated = true;
            await reader.cancel().catch(() => {});
            break;
          }
        }
      }
      const buf = chunks.length ? Buffer.concat(chunks).subarray(0, maxBytes) : EMPTY;
      if (res.status === 429) stats.rateLimited++;
      if (res.status === 403) stats.forbidden++;
      if ((res.status === 403 || res.status === 503 || res.status === 429) && CHALLENGE.test(buf.subarray(0, 8192).toString('utf8'))) stats.challenged++;
      let location = null;
      if (h.location) {
        try {
          location = new URL(h.location, url).href;
        } catch {
          location = null;
        }
      }
      return tell({
        url,
        status: res.status,
        headers: h,
        cookies,
        buf,
        text: buf.toString('utf8'),
        size,
        truncated,
        location,
        ttfb,
        ms: Date.now() - started,
      }, method);
    } catch (e) {
      const error = errorText(e);
      if (error === 'timed out') stats.timeouts++;
      else stats.failed++;
      return { url, status: 0, error, headers: {}, cookies: [], buf: EMPTY, text: '', ms: Date.now() - started };
    }
  }

  // Slow down and try once more when the site says "too many requests".
  async function sendPolite(url, opts) {
    const r = await send(url, opts);
    if (r.status !== 429 || opts.retry === false || (opts.method && opts.method !== 'GET' && opts.method !== 'HEAD')) return r;
    const wait = Math.min(Number(r.headers['retry-after']) || 2, 5) * 1000;
    await new Promise((res) => setTimeout(res, wait));
    stats.retried++;
    return send(url, opts);
  }

  function request(url, opts = {}) {
    const key = `${opts.method || 'GET'} ${url} ${JSON.stringify(opts.headers || {})} ${opts.body || ''}`;
    if (opts.cache !== false && cache.has(key)) return cache.get(key);
    const p = sendPolite(url, opts);
    if (opts.cache !== false) cache.set(key, p);
    return p;
  }

  /** Follow redirects by hand, so we can show every hop. */
  async function follow(url, opts = {}, max = 10) {
    const chain = [];
    let current = url;
    for (let i = 0; i <= max; i++) {
      const r = await request(current, opts);
      chain.push(r);
      if (r.status >= 300 && r.status < 400 && r.location) {
        if (chain.some((c) => c.url === r.location)) return { final: r, chain, loop: true };
        current = r.location;
        continue;
      }
      return { final: r, chain };
    }
    return { final: chain[chain.length - 1], chain, loop: true };
  }

  return {
    request,
    follow,
    stats,
    /** Call fn(response, method) for every answer from now on (used to look at error pages). */
    watch(fn) {
      watchers.push(fn);
    },
    get count() {
      return count;
    },
  };
}
