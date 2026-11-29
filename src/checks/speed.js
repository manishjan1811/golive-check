// Speed: what we can measure without a browser, plus Google PageSpeed (with --psi).
import { alpnProtocol } from '../tls.js';
import { crawl } from '../crawl.js';
import { collect } from './code.js';
import { formatBytes, plural, pool, sameSite, shortPath } from '../util.js';

export const group = { id: 'speed', name: 'Speed' };

const median = (xs) => {
  const s = [...xs].sort((a, b) => a - b);
  return s.length ? s[Math.floor(s.length / 2)] : 0;
};

function headHtml(html) {
  const end = html.search(/<\/head>|<body\b/i);
  return end > 0 ? html.slice(0, end) : html.slice(0, 20000);
}

async function pagespeed(ctx, add) {
  const key = ctx.opts.psiKey || process.env.PAGESPEED_API_KEY || '';
  const base = ctx.opts.psiBase || 'https://www.googleapis.com/pagespeedonline/v5/runPagespeed';
  const q = new URLSearchParams({ url: ctx.page.url, strategy: 'mobile', category: 'performance' });
  if (key) q.set('key', key);
  // No retry on 429: PageSpeed's quota is per day, so waiting a few seconds does not help.
  const r = await ctx.client.request(`${base}?${q}`, { maxBytes: 20_000_000, timeout: 90000, cache: false, retry: false });
  let j = null;
  try {
    j = JSON.parse(r.text);
  } catch {
    /* not JSON */
  }
  if (!j || j.error || !j.lighthouseResult) {
    const quota = r.status === 429 || /quota/i.test(j?.error?.message || '');
    add({
      id: 'speed.pagespeed',
      title: 'Google PageSpeed (mobile)',
      status: 'skip',
      summary: quota
        ? 'Google\'s free PageSpeed quota is used up. Add a free API key with --psi-key (or PAGESPEED_API_KEY)'
        : `PageSpeed could not test the page: ${(j?.error?.message || r.error || r.status || 'no answer').toString().slice(0, 120)}`,
    });
    return;
  }
  const lr = j.lighthouseResult;
  const score = Math.round((lr.categories?.performance?.score ?? 0) * 100);
  const a = lr.audits || {};
  const lab = [
    ['Largest Contentful Paint', a['largest-contentful-paint']?.displayValue],
    ['Total Blocking Time', a['total-blocking-time']?.displayValue],
    ['Cumulative Layout Shift', a['cumulative-layout-shift']?.displayValue],
  ].filter(([, v]) => v);
  const fm = j.loadingExperience?.metrics || {};
  const field = [];
  if (fm.LARGEST_CONTENTFUL_PAINT_MS) field.push(`LCP ${(fm.LARGEST_CONTENTFUL_PAINT_MS.percentile / 1000).toFixed(1)} s (${fm.LARGEST_CONTENTFUL_PAINT_MS.category})`);
  if (fm.INTERACTION_TO_NEXT_PAINT) field.push(`INP ${fm.INTERACTION_TO_NEXT_PAINT.percentile} ms (${fm.INTERACTION_TO_NEXT_PAINT.category})`);
  if (fm.CUMULATIVE_LAYOUT_SHIFT_SCORE) field.push(`CLS ${(fm.CUMULATIVE_LAYOUT_SHIFT_SCORE.percentile / 100).toFixed(2)} (${fm.CUMULATIVE_LAYOUT_SHIFT_SCORE.category})`);
  add({
    id: 'speed.pagespeed',
    title: 'Google PageSpeed (mobile)',
    level: score < 50 ? 'medium' : 'low',
    status: score >= 90 ? 'pass' : 'fail',
    summary: `Performance score ${score}/100 on a mid-range phone${field.length ? `. Real visitors: ${j.loadingExperience.overall_category || 'see below'}` : ''}`,
    evidence: [...lab.map(([k, v]) => `${k}: ${v}`), ...(field.length ? [`Real visitors (28 days): ${field.join(', ')}`] : [])],
    why: 'Google uses these Core Web Vitals to rank pages, and slow pages lose visitors before they load.',
    fix: 'Open pagespeed.web.dev for this page: it lists the biggest fixes first (usually images, unused JavaScript and slow fonts).',
  });
}

export async function run(ctx, add) {
  const { page, client } = ctx;
  const c = (ctx.opts.pages ?? 25) > 0 ? await crawl(ctx) : { pages: [] };
  const pages = c.pages.length ? c.pages : [{ url: page.url, finalUrl: page.url, ttfb: page.ttfb, html: true, images: [] }];

  // 1. Server response time
  const times = pages.filter((p) => p.ttfb !== undefined && !p.error).map((p) => p.ttfb);
  const t = median(times);
  add({
    id: 'speed.server',
    title: 'Server response time',
    level: t > 1800 ? 'medium' : 'low',
    status: t > 800 ? 'fail' : 'pass',
    summary: `The server starts answering in ${t} ms${times.length > 1 ? ` (middle value of ${times.length} pages)` : ''}${t > 800 ? '. Aim for under 800 ms' : ''}`,
    why: 'Nothing can show until the server answers. Google counts this in its speed scores. (Measured from this computer, so distance adds a little.)',
    fix: 'Turn on page caching (a cache plugin on WordPress, static or ISR pages on Next.js), use a CDN, and check slow database queries.',
  });

  // 2. HTML size
  const htmlSize = page.size || page.buf?.length || 0;
  add({
    id: 'speed.html-size',
    title: 'HTML size',
    level: htmlSize > 1_500_000 ? 'medium' : 'low',
    status: htmlSize > 500_000 ? 'fail' : 'pass',
    summary: `The home page HTML is ${formatBytes(htmlSize)}${htmlSize > 500_000 ? ' (large)' : ''}`,
    why: 'Very large HTML (often from inline data or page builders) is slow to download and to read on phones.',
    fix: 'Move big inline data, SVGs and styles into separate cached files, and load long lists page by page.',
  });

  // 3. Big images
  const imgUrls = [...new Set(pages.flatMap((p) => (p.images || []).map((i) => i.src)).filter((u) => u && /^https?:/i.test(u)))].slice(0, 40);
  if (!c.pages.length) {
    for (const t2 of ctx.doc.tags) if (t2.name === 'img' && t2.attrs.src) {
      try {
        imgUrls.push(new URL(t2.attrs.src, page.url).href);
      } catch {
        /* skip */
      }
    }
  }
  const sizes = await pool([...new Set(imgUrls)].slice(0, 40), 6, async (u) => {
    const r = await client.request(u, { method: 'HEAD', timeout: 8000 });
    const len = Number(r.headers['content-length'] || 0);
    return { u, len, type: r.headers['content-type'] || '' };
  });
  const big = sizes.filter((s) => s.len > 300_000).sort((a, b) => b.len - a.len);
  add({
    id: 'speed.images',
    title: 'Image file sizes',
    level: big.some((s) => s.len > 1_000_000) ? 'medium' : 'low',
    status: big.length ? 'fail' : 'pass',
    summary: big.length
      ? `${plural(big.length, 'image')} over 300 KB (${formatBytes(big.reduce((n, s) => n + s.len, 0))} in total)`
      : sizes.length
        ? `Checked ${plural(sizes.length, 'image')}: none over 300 KB`
        : 'No images found',
    evidence: big.slice(0, 8).map((s) => `${formatBytes(s.len)} ${shortPath(s.u)}`),
    why: 'Images are usually the heaviest part of a page. Big ones make phones on mobile data wait.',
    fix: 'Resize images to the size they are shown at and save them as WebP or AVIF (Squoosh.app, or an image plugin on WordPress).',
  });

  // 4. Layout shift and lazy loading
  const allImgs = pages.flatMap((p) => (p.images || []).map((i, n) => ({ ...i, n })));
  const unsized = allImgs.filter((i) => !i.sized && !/\.svg(\?|$)/i.test(i.src || ''));
  const eager = pages.flatMap((p) => ((p.images || []).length > 4 ? p.images.slice(3).filter((i) => !i.lazy) : []));
  add({
    id: 'speed.image-tags',
    title: 'Image width, height and lazy loading',
    level: 'low',
    status: unsized.length > 2 || eager.length > 3 ? 'fail' : 'pass',
    summary: unsized.length > 2 || eager.length > 3
      ? [unsized.length ? `${plural(unsized.length, 'image')} without width and height` : '', eager.length ? `${plural(eager.length, 'image')} lower on the page without loading="lazy"` : ''].filter(Boolean).join(', ')
      : !allImgs.length
        ? 'No images found'
        : unsized.length
          ? `Most images have sizes set (${plural(unsized.length, 'image')} without width and height)`
          : 'Images have sizes set, and lower images load lazily',
    why: 'Without width and height the page jumps while images load (Cumulative Layout Shift). Lazy loading skips images the visitor has not scrolled to yet.',
    fix: 'Add width="…" height="…" to every <img>, and loading="lazy" to images below the first screen.',
  });

  // 5. Render-blocking scripts in <head>
  const head = headHtml(page.text);
  const blocking = [...head.matchAll(/<script\b([^>]*)\bsrc=["']([^"']+)["']([^>]*)>/gi)]
    .filter((m) => !/\b(async|defer|nomodule)\b|type=["']module["']/i.test(m[1] + m[3]))
    .map((m) => m[2]);
  const cssCount = (head.match(/<link\b[^>]*rel=["']stylesheet["'][^>]*>/gi) || []).length;
  add({
    id: 'speed.blocking',
    title: 'Scripts that block the page',
    level: blocking.length > 3 ? 'medium' : 'low',
    status: blocking.length || cssCount > 6 ? 'fail' : 'pass',
    summary: blocking.length || cssCount > 6
      ? [blocking.length ? `${plural(blocking.length, 'script')} in <head> without async or defer` : '', cssCount > 6 ? `${cssCount} separate CSS files` : ''].filter(Boolean).join(', ')
      : 'No scripts block the first paint',
    evidence: blocking.slice(0, 6).map((s) => shortPath(new URL(s, page.url).href)),
    why: 'The browser stops drawing the page until each of these scripts is downloaded and run.',
    fix: 'Add defer (or async) to scripts that are not needed for the first screen, and combine small CSS files.',
  });

  // 6. Caching of static files
  const { files } = await collect(ctx);
  const assets = [...files.slice(0, 4).map((f) => f.url), ...[...head.matchAll(/<link\b[^>]*rel=["']stylesheet["'][^>]*href=["']([^"']+)["']/gi)].map((m) => new URL(m[1], page.url).href).filter((u) => sameSite(u, ctx.host)).slice(0, 2), ...imgUrls.filter((u) => sameSite(u, ctx.host)).slice(0, 2)];
  const cache = await pool([...new Set(assets)], 4, async (u) => {
    const r = await client.request(u, { method: 'HEAD', timeout: 8000 });
    const cc = (r.headers['cache-control'] || '').toLowerCase();
    const age = Number((cc.match(/max-age=(\d+)/) || [])[1] || 0);
    const weak = r.status === 200 && (!cc || /no-store|no-cache/.test(cc) || age < 86400);
    return { u, cc, weak };
  });
  const weak = cache.filter((x) => x.weak);
  const fixedByHost = ctx.platform === 'github-pages';
  add({
    id: 'speed.caching',
    title: 'Browser caching of files',
    level: 'low',
    status: weak.length ? (fixedByHost ? 'info' : 'fail') : 'pass',
    summary: !cache.length
      ? 'No static files to check'
      : weak.length
        ? `${weak.length} of ${plural(cache.length, 'static file')} are not cached for at least a day${fixedByHost ? ' (GitHub Pages always uses 10 minutes, and you cannot change it)' : ''}`
        : `Checked ${plural(cache.length, 'static file')}: all cached by the browser`,
    evidence: weak.slice(0, 5).map((x) => `${shortPath(x.u)}: ${x.cc || 'no Cache-Control'}`),
    why: 'Without caching, returning visitors download the same files again on every page.',
    fix: 'Send Cache-Control: public, max-age=31536000, immutable for files with a hash in the name, and at least a few days for images.',
  });

  // 7. HTTP/2
  if (ctx.https && !ctx.local) {
    const a = await alpnProtocol(ctx.host, Number(ctx.url.port || 443), 8000);
    const h3 = /h3/.test(page.headers['alt-svc'] || '');
    if (a.ok) {
      add({
        id: 'speed.http2',
        title: 'HTTP/2',
        level: 'low',
        status: a.protocol === 'h2' ? 'pass' : 'fail',
        summary: a.protocol === 'h2' ? `HTTP/2 is on${h3 ? ', and HTTP/3 too' : ''}` : 'The server only speaks HTTP/1.1',
        why: 'HTTP/2 loads many files over one connection, which is much faster for modern pages.',
        fix: 'Turn on HTTP/2 in your server (nginx: listen 443 ssl http2;) or put a CDN like Cloudflare in front.',
      });
    }
  }

  // 8. Fonts
  const gfonts = [...ctx.doc.html.matchAll(/fonts\.googleapis\.com\/css2?\?[^"'\s)]+/g)].map((m) => m[0]);
  const noSwap = gfonts.filter((u) => !/display=(swap|optional|fallback)/.test(u));
  if (gfonts.length) {
    add({
      id: 'speed.fonts',
      title: 'Text shows while fonts load',
      level: 'low',
      status: noSwap.length ? 'fail' : 'pass',
      summary: noSwap.length ? 'Google Fonts are loaded without display=swap, so text can stay invisible while they load' : 'Google Fonts use display=swap',
      fix: 'Add &display=swap to the Google Fonts address (or host the fonts yourself with font-display: swap).',
    });
  }

  // 9. Third-party scripts
  const origins = new Set();
  for (const s of ctx.doc.scripts) {
    if (!s.attrs.src) continue;
    try {
      const u = new URL(s.attrs.src, page.url);
      if (!sameSite(u.href, ctx.host)) origins.add(u.hostname);
    } catch {
      /* skip */
    }
  }
  add({
    id: 'speed.third-party',
    title: 'Number of third-party scripts',
    level: 'low',
    status: origins.size > 8 ? 'fail' : 'pass',
    summary: origins.size ? `${plural(origins.size, 'other website')} load${origins.size === 1 ? 's' : ''} scripts on the home page${origins.size > 8 ? ' (a lot)' : ''}` : 'No scripts from other websites on the home page',
    evidence: origins.size > 8 ? [...origins].slice(0, 12) : [],
    why: 'Every extra chat widget, tracker and embed slows the page and can break it if that service is down.',
    fix: 'Remove scripts you no longer use, and load chat widgets and trackers after the page is ready.',
  });

  // 10. Compression
  const enc = page.headers['content-encoding'] || '';
  const bigJs = files.find((f) => (f.size || 0) > 20000);
  const jsEnc = bigJs ? bigJs.headers['content-encoding'] || '' : null;
  const uncompressed = [];
  const bigHtml = htmlSize > 2000;
  if (bigHtml && !enc) uncompressed.push('the HTML page');
  if (bigJs && !jsEnc) uncompressed.push('JavaScript files');
  add({
    id: 'speed.compression',
    title: 'Text compression (gzip / brotli)',
    level: 'low',
    status: uncompressed.length ? 'fail' : bigHtml || bigJs ? 'pass' : 'skip',
    summary: uncompressed.length
      ? `${uncompressed.join(' and ')} ${uncompressed.length === 1 ? 'is' : 'are'} sent without compression`
      : bigHtml || bigJs
        ? `Compressed (${[enc, jsEnc].filter(Boolean)[0] || 'yes'})`
        : 'The files are too small to need compression',
    why: 'Compression makes text files 3 to 5 times smaller, so pages load faster on mobile data.',
    fix: 'Turn on gzip or brotli in your server or hosting settings (most hosts and CDNs do it with one switch).',
  });

  // 11. JavaScript weight
  const js = ctx.found.jsBytes;
  add({
    id: 'speed.javascript',
    title: 'JavaScript size',
    level: 'low',
    status: js > 2_000_000 ? 'fail' : 'pass',
    summary: `${formatBytes(js)} of the site's own JavaScript${js > 2_000_000 ? ' (heavy for phones)' : ''}`,
    why: 'Large JavaScript makes phones slow to show the page and hurts Google\'s Core Web Vitals.',
    fix: 'Split code by page (lazy loading), remove unused libraries, and check the bundle with a bundle analyzer.',
  });

  // 12. Google PageSpeed (only with --psi)
  if (ctx.opts.psi && !ctx.opts.offline) await pagespeed(ctx, add);
}
