// A tiny Chrome DevTools Protocol client with no dependencies.
// It starts the Chrome (or Edge / Chromium / Brave) already on this computer in headless
// mode, opens the page like a phone would, and reads what really happened.
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, delimiter } from 'node:path';
import { pathToFileURL } from 'node:url';

const CANDIDATES = {
  darwin: [
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Chromium.app/Contents/MacOS/Chromium',
    '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
    '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser',
  ],
  win32: [
    `${process.env.PROGRAMFILES}\\Google\\Chrome\\Application\\chrome.exe`,
    `${process.env['PROGRAMFILES(X86)']}\\Google\\Chrome\\Application\\chrome.exe`,
    `${process.env.LOCALAPPDATA}\\Google\\Chrome\\Application\\chrome.exe`,
    `${process.env['PROGRAMFILES(X86)']}\\Microsoft\\Edge\\Application\\msedge.exe`,
  ],
  linux: [],
};
const PATH_NAMES = ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser', 'microsoft-edge', 'brave-browser'];

/** Path of a Chrome-like browser on this computer, or null. */
export function findChrome(custom) {
  for (const p of [custom, process.env.CHROME_PATH, ...(CANDIDATES[process.platform] || [])]) if (p && existsSync(p)) return p;
  for (const dir of (process.env.PATH || '').split(delimiter)) {
    for (const n of PATH_NAMES) if (dir && existsSync(join(dir, n))) return join(dir, n);
  }
  return null;
}

export function browserSupported() {
  return typeof WebSocket === 'function';
}

function connect(url) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    let id = 0;
    const pending = new Map();
    const listeners = new Set();
    ws.onopen = () =>
      resolve({
        send(method, params = {}, sessionId) {
          const msgId = ++id;
          ws.send(JSON.stringify({ id: msgId, method, params, ...(sessionId ? { sessionId } : {}) }));
          return new Promise((res, rej) => pending.set(msgId, { res, rej }));
        },
        on(fn) {
          listeners.add(fn);
          return () => listeners.delete(fn);
        },
        close() {
          try {
            ws.close();
          } catch {
            /* closed */
          }
        },
      });
    ws.onerror = () => reject(new Error('Could not connect to Chrome'));
    ws.onmessage = (ev) => {
      const m = JSON.parse(typeof ev.data === 'string' ? ev.data : Buffer.from(ev.data).toString());
      if (m.id && pending.has(m.id)) {
        const p = pending.get(m.id);
        pending.delete(m.id);
        if (m.error) p.rej(new Error(m.error.message));
        else p.res(m.result);
      } else listeners.forEach((fn) => fn(m));
    };
    ws.onclose = () => {
      for (const p of pending.values()) p.rej(new Error('Chrome closed the connection'));
      pending.clear();
    };
  });
}

/**
 * Start headless Chrome. Returns { cdp, close }.
 * On Linux, Chrome's sandbox is sometimes blocked (Docker, Ubuntu 24.04 CI runners),
 * so one retry without it is made there.
 */
export async function launch(chromePath, opts = {}) {
  try {
    return await start(chromePath, opts);
  } catch (e) {
    if (process.platform !== 'linux' || opts.noSandbox) throw e;
    return start(chromePath, { ...opts, noSandbox: true });
  }
}

async function start(chromePath, { timeout = 20000, noSandbox = false } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'golive-chrome-'));
  const args = [
    '--headless=new',
    '--remote-debugging-port=0',
    `--user-data-dir=${dir}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-extensions',
    '--disable-background-networking',
    '--disable-sync',
    '--disable-component-update',
    '--mute-audio',
    '--hide-scrollbars',
    // New Chrome quietly upgrades http:// to https:// and, in headless mode, blocks the page
    // when the site has no HTTPS. GoLive Check reports missing HTTPS itself, so load what we are given.
    '--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable,HttpsFirstModeV2ForEngagedSites',
    'about:blank',
  ];
  if (noSandbox || (typeof process.getuid === 'function' && process.getuid() === 0)) args.push('--no-sandbox');
  const proc = spawn(chromePath, args, { stdio: ['ignore', 'ignore', 'pipe'] });
  const cleanup = () => {
    try {
      proc.kill();
    } catch {
      /* gone */
    }
    setTimeout(() => rmSync(dir, { recursive: true, force: true }), 300).unref();
  };
  let wsUrl;
  try {
    wsUrl = await new Promise((resolve, reject) => {
      let buf = '';
      const t = setTimeout(() => reject(new Error('Chrome did not start in time')), timeout);
      proc.stderr.on('data', (d) => {
        buf += d;
        const m = buf.match(/DevTools listening on (ws:\/\/\S+)/);
        if (m) {
          clearTimeout(t);
          resolve(m[1]);
        }
      });
      proc.on('error', (e) => {
        clearTimeout(t);
        reject(e);
      });
      proc.on('exit', (code) => {
        clearTimeout(t);
        reject(new Error(`Chrome stopped (exit code ${code})`));
      });
    });
  } catch (e) {
    cleanup();
    throw e;
  }
  const cdp = await connect(wsUrl);
  return {
    cdp,
    async close() {
      try {
        await Promise.race([cdp.send('Browser.close'), new Promise((r) => setTimeout(r, 1500))]);
      } catch {
        /* already closed */
      }
      cdp.close();
      cleanup();
    },
  };
}

async function newPage(cdp) {
  const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
  return { sessionId, send: (m, p) => cdp.send(m, p, sessionId) };
}

export const BLOCKED = ['*://polyfill.io/*', '*://*.polyfill.io/*', '*://polyfill.com/*', '*://*.polyfill.com/*'];

// Runs before the page's own code: records Core Web Vitals as they happen.
const VITALS = `(() => {
  const g = (window.__golive = { lcp: 0, cls: 0, tbt: 0 });
  try { new PerformanceObserver((l) => { for (const e of l.getEntries()) g.lcp = e.startTime; }).observe({ type: 'largest-contentful-paint', buffered: true }); } catch (e) {}
  try { new PerformanceObserver((l) => { for (const e of l.getEntries()) if (!e.hadRecentInput) g.cls += e.value; }).observe({ type: 'layout-shift', buffered: true }); } catch (e) {}
  try { new PerformanceObserver((l) => { for (const e of l.getEntries()) g.tbt += Math.max(0, e.duration - 50); }).observe({ type: 'longtask', buffered: true }); } catch (e) {}
})();`;

// Runs after load: reads the page as a visitor (and a screen reader) would get it.
export const INSPECT = `(() => {
  const vis = (el) => { const r = el.getBoundingClientRect(); const cs = getComputedStyle(el); return r.width > 0 && r.height > 0 && cs.visibility !== 'hidden' && cs.display !== 'none' && cs.opacity !== '0'; };
  const desc = (el) => { const tag = el.tagName.toLowerCase(); const id = el.id ? '#' + el.id : ''; const cls = typeof el.className === 'string' && el.className.trim() ? '.' + el.className.trim().split(/\\s+/).slice(0, 2).join('.') : ''; return (tag + id + cls).slice(0, 60); };
  const byIds = (ids) => (ids || '').split(/\\s+/).map((id) => (document.getElementById(id) || {}).textContent || '').join(' ').trim();
  const name = (el) => ((el.getAttribute('aria-label') || '').trim() || byIds(el.getAttribute('aria-labelledby')) || (el.innerText || el.textContent || '').trim() || (el.getAttribute('title') || '').trim() || [...el.querySelectorAll('img[alt]')].map((i) => i.alt).join(' ').trim() || ((el.querySelector('svg title') || {}).textContent || '').trim());

  const fields = [...document.querySelectorAll('input, select, textarea')].filter((el) => !['hidden', 'submit', 'button', 'reset', 'image'].includes((el.type || '').toLowerCase()) && vis(el));
  const unlabeled = fields.filter((el) => !(el.labels && el.labels.length) && !el.getAttribute('aria-label') && !byIds(el.getAttribute('aria-labelledby')) && !el.title)
    .map((el) => desc(el) + (el.name ? '[name=' + el.name + ']' : '') + (el.placeholder ? ' (placeholder only: "' + el.placeholder.slice(0, 30) + '")' : ''));
  const buttons = [...document.querySelectorAll('button, [role=button]')].filter(vis);
  const anchors = [...document.querySelectorAll('a[href]')].filter(vis);
  const unnamedButtons = buttons.filter((el) => !name(el)).map(desc);
  const unnamedLinks = anchors.filter((el) => !name(el)).map((el) => desc(el) + ' → ' + (el.getAttribute('href') || '').slice(0, 50));
  const headings = [...document.querySelectorAll('h1, h2, h3, h4, h5, h6')].filter(vis).map((h) => Number(h.tagName[1]));
  const noAlt = [...document.querySelectorAll('img')].filter(vis).filter((i) => !i.hasAttribute('alt')).map((i) => (i.currentSrc || i.src || '').split('/').pop().slice(0, 50));

  // Any CSS colour (rgb, hsl, oklab, oklch, lab, color()) to RGBA, using a 1×1 canvas for the modern formats.
  const cv = document.createElement('canvas'); cv.width = cv.height = 1;
  const cx = cv.getContext('2d', { willReadFrequently: true });
  const parse = (c) => {
    if (!c) return null;
    const m = /^rgba?\\(([^)]+)\\)$/.exec(c.trim());
    if (m) { const p = m[1].split(/[\\s,\\/]+/).filter(Boolean).map(Number); return { r: p[0], g: p[1], b: p[2], a: p.length > 3 ? p[3] : 1 }; }
    if (!cx) return null;
    cx.clearRect(0, 0, 1, 1); cx.fillStyle = 'rgba(0,0,0,0)'; cx.fillStyle = c; cx.fillRect(0, 0, 1, 1);
    const d = cx.getImageData(0, 0, 1, 1).data;
    return { r: d[0], g: d[1], b: d[2], a: d[3] / 255 };
  };
  const seen0 = (el) => { let o = 1; for (let e = el; e && e.nodeType === 1; e = e.parentElement) { o *= parseFloat(getComputedStyle(e).opacity) || 0; if (o < 0.1) return false; } return true; };
  const over = (top, base) => ({ r: top.r * top.a + base.r * (1 - top.a), g: top.g * top.a + base.g * (1 - top.a), b: top.b * top.a + base.b * (1 - top.a) });
  const lum = (c) => { const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); }; return 0.2126 * f(c.r) + 0.7152 * f(c.g) + 0.0722 * f(c.b); };
  // What is painted under the text: on screen, read the real stack at that point (this catches
  // see-through headers over a hero); below the fold, fall back to the parent elements.
  const MEDIA = /^(IMG|VIDEO|CANVAS|PICTURE|IFRAME)$/;
  const background = (el) => {
    const r = el.getBoundingClientRect();
    const x = r.left + Math.min(r.width / 2, 20), y = r.top + r.height / 2;
    const onScreen = x >= 0 && y >= 0 && x < innerWidth && y < innerHeight;
    const chain = onScreen ? document.elementsFromPoint(x, y) : [];
    if (!chain.length) for (let e = el; e && e.nodeType === 1; e = e.parentElement) chain.push(e);
    const layers = [];
    for (const e of chain) {
      if (MEDIA.test(e.tagName)) return null;
      const cs = getComputedStyle(e);
      if (cs.backgroundImage && cs.backgroundImage !== 'none') return null;
      for (const ps of ['::before', '::after']) { const p = getComputedStyle(e, ps); if (p.content !== 'none' && ((p.backgroundImage && p.backgroundImage !== 'none') || (parse(p.backgroundColor) || { a: 0 }).a > 0)) return null; }
      const c = parse(cs.backgroundColor);
      if (c && c.a > 0) { layers.push(c); if (c.a >= 1) break; }
    }
    let base = { r: 255, g: 255, b: 255 };
    for (const l of layers.reverse()) base = over(l, base);
    return base;
  };
  const lowContrast = []; const seen = new Set(); let checked = 0;
  const walker = document.createTreeWalker(document.body || document.documentElement, NodeFilter.SHOW_TEXT);
  for (let n = walker.nextNode(); n && checked < 500; n = walker.nextNode()) {
    const text = n.nodeValue.trim(); const el = n.parentElement;
    if (!text || !el || !vis(el) || !seen0(el) || ['SCRIPT', 'STYLE', 'NOSCRIPT'].includes(el.tagName)) continue;
    checked++;
    const cs = getComputedStyle(el); const fg = parse(cs.color); const bg = background(el);
    if (!fg || !bg) continue;
    // Gradient or image-filled text (background-clip: text) and see-through text cannot be measured this way.
    const fill = parse(cs.webkitTextFillColor);
    if (fg.a < 0.2 || (fill && fill.a < 0.2) || /text/.test(cs.backgroundClip + ' ' + cs.webkitBackgroundClip)) continue;
    const ratio = (Math.max(lum(over(fg, bg)), lum(bg)) + 0.05) / (Math.min(lum(over(fg, bg)), lum(bg)) + 0.05);
    const size = parseFloat(cs.fontSize); const bold = parseInt(cs.fontWeight, 10) >= 700;
    const need = size >= 24 || (size >= 18.66 && bold) ? 3 : 4.5;
    const key = cs.color + '|' + text.slice(0, 20);
    // A ratio near 1:1 means the text would be invisible; on a real page that almost always means
    // the true background (an image, a video, a pseudo-element) could not be measured, so skip it.
    if (ratio < 1.15) continue;
    if (ratio < need && !seen.has(key)) { seen.add(key); lowContrast.push({ text: text.slice(0, 40), ratio: Math.round(ratio * 100) / 100, need }); }
  }

  const width = document.documentElement.clientWidth || window.innerWidth; // layout width; innerWidth grows when Chrome zooms out to fit wide content
  const wide = document.documentElement.scrollWidth > width + 2
    ? [...document.querySelectorAll('body *')].filter((el) => { const r = el.getBoundingClientRect(); return r.right > width + 2 && r.width > 0; }).slice(0, 3).map(desc)
    : [];
  const nav = performance.getEntriesByType('navigation')[0] || {};
  const fcp = (performance.getEntriesByName('first-contentful-paint')[0] || {}).startTime || 0;
  return JSON.stringify({
    words: ((document.body && document.body.innerText) || '').trim().split(/\\s+/).filter(Boolean).length,
    links: [...document.querySelectorAll('a[href]')].map((a) => a.href).filter((h) => /^https?:/.test(h)).slice(0, 300),
    title: document.title,
    overflow: { scrollWidth: document.documentElement.scrollWidth, width, wide },
    a11y: { unlabeled, unnamedButtons, unnamedLinks, noAlt, lowContrast, checkedText: checked, counts: { fields: fields.length, buttons: buttons.length, links: anchors.length }, headings },
    timing: { fcp: Math.round(fcp), dcl: Math.round(nav.domContentLoadedEventEnd || 0), load: Math.round(nav.loadEventEnd || 0) },
  });
})()`;

// The vitals live in the page's own world (VITALS runs there), so they are read separately,
// as plain numbers. returnByValue copies them without the page's JSON.stringify.
const READ_VITALS = `(() => { const g = window.__golive; const n = (v) => (typeof v === 'number' && v === v ? v : 0); return g && typeof g === 'object' ? { lcp: n(g.lcp), cls: n(g.cls), tbt: n(g.tbt) } : null; })()`;

/**
 * Run our own code in an isolated world, the way Lighthouse does: it sees the same page (DOM)
 * but its own copy of JSON, Array.prototype, getComputedStyle and the rest, so a site that
 * changes those cannot change our results. If the page navigates and the world is gone, try once more.
 */
export async function evaluateIsolated(send, expression) {
  for (let attempt = 0; ; attempt++) {
    const { frameTree } = await send('Page.getFrameTree');
    const { executionContextId } = await send('Page.createIsolatedWorld', { frameId: frameTree.frame.id, worldName: 'golive' });
    try {
      return await send('Runtime.evaluate', { expression, contextId: executionContextId, returnByValue: true });
    } catch (e) {
      if (attempt > 0 || !/Cannot find context|context was destroyed/i.test(e.message)) throw e;
    }
  }
}

/**
 * Open one page like a phone (412 × 915) and report what happened.
 * Returns { errors, failed, bad, requests, bytes, cookies, screenshot, inspect }.
 */
export async function inspectPage(cdp, url, { timeout = 25000, screenshot = true } = {}) {
  const page = await newPage(cdp);
  const { send, sessionId } = page;
  const out = { errors: [], failed: [], bad: [], requests: 0, bytes: 0, cookies: [], screenshot: null, inspect: null, timedOut: false, navError: null, apiCalls: [] };
  const urls = new Map();
  let inflight = 0;
  let lastNet = Date.now();
  let loaded = false;
  let loadedAt = 0;
  const off = cdp.on((m) => {
    if (m.sessionId !== sessionId) return;
    const p = m.params || {};
    switch (m.method) {
      case 'Runtime.exceptionThrown':
        out.errors.push((p.exceptionDetails?.exception?.description || p.exceptionDetails?.text || 'Script error').split('\n')[0].slice(0, 200));
        break;
      case 'Runtime.consoleAPICalled':
        if (p.type === 'error') out.errors.push((p.args || []).map((a) => a.value ?? a.description ?? '').join(' ').slice(0, 200));
        break;
      case 'Log.entryAdded':
        if (p.entry?.level === 'error' && p.entry.source !== 'network') out.errors.push(`${p.entry.text}`.slice(0, 200));
        break;
      case 'Network.requestWillBeSent':
        out.requests++;
        if ((p.type === 'XHR' || p.type === 'Fetch') && (p.request?.method || 'GET') === 'GET' && out.apiCalls.length < 100) out.apiCalls.push(p.request.url);
        inflight++;
        lastNet = Date.now();
        urls.set(p.requestId, p.request?.url);
        break;
      case 'Network.responseReceived':
        if (p.response?.status >= 400) out.bad.push({ url: p.response.url, status: p.response.status, type: p.type });
        break;
      case 'Network.loadingFinished':
        inflight = Math.max(0, inflight - 1);
        lastNet = Date.now();
        out.bytes += p.encodedDataLength || 0;
        break;
      case 'Network.loadingFailed':
        inflight = Math.max(0, inflight - 1);
        lastNet = Date.now();
        if (!p.canceled) out.failed.push({ url: urls.get(p.requestId), reason: p.blockedReason || p.errorText, type: p.type });
        break;
      case 'Page.loadEventFired':
        loaded = true;
        loadedAt = Date.now();
        break;
      default:
    }
  });
  try {
    await send('Page.enable');
    await send('Runtime.enable');
    await send('Network.enable');
    await send('Log.enable');
    await send('Emulation.setDeviceMetricsOverride', { width: 412, height: 915, deviceScaleFactor: 2, mobile: true });
    await send('Emulation.setTouchEmulationEnabled', { enabled: true });
    const { userAgent } = await cdp.send('Browser.getVersion');
    await send('Network.setUserAgentOverride', { userAgent: userAgent.replace('HeadlessChrome', 'Chrome') });
    await send('Page.addScriptToEvaluateOnNewDocument', { source: VITALS });
    // Never run scripts from domains known to serve malware.
    await send('Network.setBlockedURLs', { urls: BLOCKED });
    const nav = await send('Page.navigate', { url });
    if (nav?.errorText) out.navError = nav.errorText;
    const start = Date.now();
    // Wait for the load event, then for the network to stay quiet for a second.
    // Some sites never go quiet (analytics beacons, prefetching, polling), so stop 8 s after load.
    while (Date.now() - start < timeout) {
      await new Promise((r) => setTimeout(r, 200));
      if (loaded && ((inflight <= 0 && Date.now() - lastNet > 1000) || Date.now() - loadedAt > 8000)) break;
    }
    out.timedOut = !loaded;
    await new Promise((r) => setTimeout(r, 800)); // let the last LCP entry settle
    const res = await evaluateIsolated(send, INSPECT);
    out.inspect = JSON.parse(res.result?.value || 'null');
    if (out.inspect) {
      try {
        out.inspect.vitals = (await send('Runtime.evaluate', { expression: READ_VITALS, returnByValue: true })).result?.value || null;
      } catch {
        out.inspect.vitals = null; // the page navigated away while we read it
      }
    }
    // Did Chrome really show the page, or its own error page?
    const where = await send('Runtime.evaluate', { expression: 'location.href', returnByValue: true });
    if (/^chrome-error:/.test(where.result?.value || '')) out.navError = out.navError || 'Chrome showed its own error page';
    const { cookies } = await cdp.send('Storage.getCookies');
    out.cookies = cookies || [];
    if (screenshot) out.screenshot = (await send('Page.captureScreenshot', { format: 'jpeg', quality: 70 })).data;
  } finally {
    off();
  }
  return out;
}

/** Print an HTML file to PDF with headless Chrome. */
export async function htmlToPdf(chromePath, htmlFile, pdfFile) {
  const b = await launch(chromePath);
  try {
    const page = await newPage(b.cdp);
    await page.send('Page.enable');
    let loaded = false;
    const off = b.cdp.on((m) => {
      if (m.sessionId === page.sessionId && m.method === 'Page.loadEventFired') loaded = true;
    });
    await page.send('Page.navigate', { url: pathToFileURL(htmlFile).href });
    for (let i = 0; i < 100 && !loaded; i++) await new Promise((r) => setTimeout(r, 100));
    off();
    await page.send('Runtime.evaluate', { expression: "document.querySelectorAll('details').forEach((d) => (d.open = true))" });
    const { data } = await page.send('Page.printToPDF', {
      printBackground: true,
      paperWidth: 8.27,
      paperHeight: 11.69,
      marginTop: 0.5,
      marginBottom: 0.5,
      marginLeft: 0.45,
      marginRight: 0.45,
    });
    writeFileSync(pdfFile, Buffer.from(data, 'base64'));
  } finally {
    await b.close();
  }
}
