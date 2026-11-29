// Known vulnerabilities (CVE / GHSA) for JavaScript packages, from the free OSV database (osv.dev).
import { pool } from './util.js';

export const NPM_NAME = {
  jQuery: 'jquery',
  'jQuery UI': 'jquery-ui',
  Bootstrap: 'bootstrap',
  AngularJS: 'angular',
  Lodash: 'lodash',
  'Moment.js': 'moment',
  Handlebars: 'handlebars',
  DOMPurify: 'dompurify',
  Vue: 'vue',
};

const CDNJS_TO_NPM = {
  jqueryui: 'jquery-ui',
  'twitter-bootstrap': 'bootstrap',
  'angular.js': 'angular',
  'lodash.js': 'lodash',
  'moment.js': 'moment',
  'handlebars.js': 'handlebars',
  'vue.js': 'vue',
  'Chart.js': 'chart.js',
  'socket.io': 'socket.io-client',
  'axios': 'axios',
};
const GOOGLE_TO_NPM = { jquery: 'jquery', jqueryui: 'jquery-ui', angularjs: 'angular' };
const VERSION = '(\\d+\\.\\d+\\.\\d+(?:-[\\w.]+)?)';

/** Package names and exact versions from CDN addresses (jsDelivr, unpkg, cdnjs, Google, jQuery CDN). */
export function packagesFromUrls(urls) {
  const out = [];
  const push = (name, version, where) => {
    if (name && version && !out.some((p) => p.name === name && p.version === version)) out.push({ name, version, where, display: `${name} ${version}` });
  };
  for (const u of urls) {
    let m;
    if ((m = u.match(new RegExp(`cdn\\.jsdelivr\\.net/npm/((?:@[^/@]+/)?[^/@]+)@${VERSION}`)))) push(m[1], m[2], u);
    else if ((m = u.match(new RegExp(`unpkg\\.com/((?:@[^/@]+/)?[^/@]+)@${VERSION}`)))) push(m[1], m[2], u);
    else if ((m = u.match(new RegExp(`cdnjs\\.cloudflare\\.com/ajax/libs/([^/]+)/${VERSION}/`)))) push(CDNJS_TO_NPM[m[1]] || m[1].toLowerCase(), m[2], u);
    else if ((m = u.match(new RegExp(`ajax\\.googleapis\\.com/ajax/libs/(jquery|jqueryui|angularjs)/${VERSION}/`)))) push(GOOGLE_TO_NPM[m[1]], m[2], u);
    else if ((m = u.match(new RegExp(`code\\.jquery\\.com/ui/${VERSION}/`)))) push('jquery-ui', m[1], u);
    else if ((m = u.match(new RegExp(`code\\.jquery\\.com/jquery-${VERSION}(?:\\.min|\\.slim)*\\.js`)))) push('jquery', m[1], u);
  }
  return out;
}

const cmp = (a, b) => {
  const pa = String(a).split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  const pb = String(b).split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < 3; i++) if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) < (pb[i] || 0) ? -1 : 1;
  return 0;
};

export const SEVERITY_LEVEL = { CRITICAL: 'high', HIGH: 'high', MODERATE: 'medium', MEDIUM: 'medium', LOW: 'low' };

/**
 * Ask OSV which of these npm packages have known vulnerabilities.
 * Returns { ok, error?, results: [{ pkg, vulns: [{ id, cve, summary, severity, fixed }] }] }.
 */
export async function osvLookup(client, pkgs, base = 'https://api.osv.dev') {
  const list = pkgs.slice(0, 30);
  if (!list.length) return { ok: true, results: [] };
  const r = await client.request(`${base}/v1/querybatch`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({ queries: list.map((p) => ({ package: { name: p.name, ecosystem: 'npm' }, version: p.version })) }),
    maxBytes: 2_000_000,
    timeout: 15000,
    cache: false,
  });
  let batch;
  try {
    batch = JSON.parse(r.text);
  } catch {
    return { ok: false, error: r.error || `osv.dev answered ${r.status}`, results: [] };
  }
  if (!Array.isArray(batch.results)) return { ok: false, error: 'osv.dev gave an unexpected answer', results: [] };
  const ids = [...new Set(batch.results.flatMap((x) => (x.vulns || []).slice(0, 12).map((v) => v.id)))].slice(0, 60);
  const details = new Map();
  await pool(ids, 6, async (id) => {
    const d = await client.request(`${base}/v1/vulns/${encodeURIComponent(id)}`, { maxBytes: 500000, timeout: 15000 });
    try {
      details.set(id, JSON.parse(d.text));
    } catch {
      /* skip */
    }
  });
  const results = list.map((pkg, i) => {
    const vulns = (batch.results[i]?.vulns || [])
      .map((v) => details.get(v.id))
      .filter(Boolean)
      .map((d) => {
        const fixes = (d.affected || [])
          .filter((a) => a.package?.name === pkg.name)
          .flatMap((a) => (a.ranges || []).flatMap((rg) => (rg.events || []).map((e) => e.fixed).filter(Boolean)))
          .filter((f) => cmp(f, pkg.version) > 0)
          .sort(cmp);
        return {
          id: d.id,
          cve: (d.aliases || []).find((a) => a.startsWith('CVE-')) || d.id,
          summary: d.summary || '',
          severity: (d.database_specific?.severity || '').toUpperCase(),
          fixed: fixes[0] || null,
        };
      });
    return { pkg, vulns };
  });
  return { ok: true, results };
}
