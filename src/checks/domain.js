// Email and domain settings, read from public DNS and RDAP (the modern WHOIS).
import { promises as systemDns } from 'node:dns';
import { Resolver } from 'node:dns/promises';
import { baseDomain, platformSuffix, daysUntil, formatDate, plural, pool } from '../util.js';

export const group = { id: 'domain', name: 'Email & domain' };

// [CNAME target, service, text the service shows when the site behind it was deleted]
export const TAKEOVER = [
  [/\.github\.io$/, 'GitHub Pages', /There isn't a GitHub Pages site here/i],
  [/\.herokuapp\.com$|\.herokudns\.com$/, 'Heroku', /no-such-app|There's nothing here, yet/i],
  [/\.s3[.-][\w.-]*amazonaws\.com$/, 'Amazon S3', /NoSuchBucket/],
  [/\.azurewebsites\.net$|\.cloudapp\.net$|\.trafficmanager\.net$|\.blob\.core\.windows\.net$/, 'Microsoft Azure', /404 Web Site not found/i],
  [/\.vercel\.app$|cname\.vercel-dns\.com$/, 'Vercel', /DEPLOYMENT_NOT_FOUND/],
  [/\.surge\.sh$/, 'Surge', /project not found/i],
  [/\.bitbucket\.io$/, 'Bitbucket', /Repository not found/i],
  [/\.ghost\.io$/, 'Ghost', /The thing you were looking for is no longer here/i],
  [/\.myshopify\.com$/, 'Shopify', /Sorry, this shop is currently unavailable/i],
  [/\.pantheonsite\.io$/, 'Pantheon', /The gods are wise/i],
  [/\.wpengine\.com$/, 'WP Engine', /The site you were looking for couldn't be found/i],
];
const CLAIMABLE = /\.azurewebsites\.net$|\.cloudapp\.net$|\.trafficmanager\.net$|\.blob\.core\.windows\.net$|\.s3[.-][\w.-]*amazonaws\.com$|\.herokudns\.com$/;

const MAIL_HOSTS = [
  [/google\.com$|googlemail\.com$/, 'Google Workspace'],
  [/outlook\.com$/, 'Microsoft 365'],
  [/zoho\.(com|in|eu)$/, 'Zoho Mail'],
  [/hostinger\.(com|in)$/, 'Hostinger Mail'],
  [/secureserver\.net$/, 'GoDaddy'],
  [/titan\.email$/, 'Titan Mail'],
  [/protonmail\.ch$/, 'Proton Mail'],
  [/registrar-servers\.com$/, 'Namecheap'],
  [/emailsrvr\.com$/, 'Rackspace'],
];
const DKIM_SELECTORS = ['google', 'default', 'selector1', 'selector2', 'k1', 'k2', 's1', 's2', 'zoho', 'mail', 'dkim'];

export const DEFAULT_DNS = '1.1.1.1,8.8.8.8';
const METHODS = ['resolveMx', 'resolveTxt', 'resolveCaa', 'resolveCname', 'resolve4'];

/**
 * Ask public DNS first, so a record added a minute ago shows up at once
 * (the computer's own resolver often remembers the old "no record" answer).
 * If public DNS is blocked on this network, fall back to the computer's resolver.
 */
export function makeResolver(servers = DEFAULT_DNS, fallback = systemDns, timeout = 3000) {
  if (!servers || servers === 'system') return fallback;
  const pub = new Resolver({ timeout, tries: 2 });
  pub.setServers(servers.split(',').map((x) => x.trim()).filter(Boolean));
  const out = {};
  for (const m of METHODS) {
    out[m] = async (name) => {
      try {
        return await pub[m](name);
      } catch (e) {
        if (e.code === 'ENODATA' || e.code === 'ENOTFOUND') throw e;
        return fallback[m](name);
      }
    };
  }
  return out;
}

async function ask(fn) {
  try {
    return { ok: true, data: await fn() };
  } catch (e) {
    return { ok: false, code: e.code || e.message, data: [] };
  }
}

const URL_HOST = /https?:\/\/([a-z0-9.-]+\.[a-z]{2,})/gi;

export async function run(ctx, add) {
  const dns = ctx.dns || makeResolver(ctx.opts.offline ? 'system' : ctx.opts.dnsServers ?? DEFAULT_DNS);
  const host = ctx.host;
  if (ctx.local || /^[\d.]+$/.test(host) || host.includes(':')) {
    add({ id: 'domain.skip', title: 'Email and domain', status: 'skip', summary: 'Skipped: this is a local address or an IP, not a domain' });
    return;
  }
  const platform = platformSuffix(host);
  if (platform) {
    add({
      id: 'domain.skip',
      title: 'Email and domain',
      status: 'skip',
      summary: `Skipped: ${host} is a free address on ${platform}, so email and DNS belong to the platform. Run again when the site has its own domain`,
    });
    return;
  }
  const domain = baseDomain(host);

  // 1. Who handles email
  const mx = await ask(() => dns.resolveMx(domain));
  const mxHosts = (mx.data || []).sort((a, b) => a.priority - b.priority).map((m) => m.exchange.toLowerCase());
  const provider = mxHosts.length ? MAIL_HOSTS.find(([re]) => mxHosts.some((m) => re.test(m)))?.[1] || mxHosts[0] : null;
  const hasMail = mxHosts.length > 0;
  add({
    id: 'domain.mx',
    title: 'Email for this domain',
    status: 'info',
    summary: hasMail ? `Email for @${domain} is handled by ${provider}` : `No email is set up for @${domain} (no MX records)`,
  });

  // 2. SPF
  const txt = await ask(() => dns.resolveTxt(domain));
  const records = (txt.data || []).map((r) => r.join(''));
  const spf = records.filter((r) => /^v=spf1\b/i.test(r));
  let spfStatus = 'pass';
  let spfLevel = 'medium';
  let spfSummary = spf[0] ? `SPF: ${spf[0].length > 90 ? `${spf[0].slice(0, 90)}…` : spf[0]}` : '';
  if (!spf.length) {
    spfStatus = 'fail';
    spfLevel = hasMail ? 'medium' : 'low';
    spfSummary = hasMail
      ? 'There is no SPF record, so anyone can send email that claims to be from your domain, and your real mail often lands in spam'
      : 'There is no SPF record. Even without email, add one so nobody can send mail as your domain';
  } else if (spf.length > 1) {
    spfStatus = 'fail';
    spfSummary = `There are ${spf.length} SPF records. Mail servers then ignore all of them`;
  } else if (/\+all\b/i.test(spf[0])) {
    spfStatus = 'fail';
    spfLevel = 'high';
    spfSummary = 'SPF ends with "+all", which allows every server in the world to send mail as you';
  } else if (!/[~-]all\b/i.test(spf[0])) {
    spfStatus = 'fail';
    spfLevel = 'low';
    spfSummary = 'SPF does not end with "~all" or "-all", so it does not block anything';
  }
  add({
    id: 'domain.spf',
    title: 'SPF (who may send your email)',
    level: spfLevel,
    status: spfStatus,
    summary: spfSummary,
    why: 'SPF tells Gmail and Outlook which servers may send email for your domain. Without it, fake "you" emails get through and real ones look suspicious.',
    fix: hasMail
      ? `Add one TXT record on ${domain}. Your email provider's help page gives the exact value (for Google Workspace: v=spf1 include:_spf.google.com ~all).`
      : `Add a TXT record on ${domain}: v=spf1 -all (it means "nobody sends email for this domain").`,
  });

  // 3. DMARC
  const dm = await ask(() => dns.resolveTxt(`_dmarc.${domain}`));
  const dmarc = (dm.data || []).map((r) => r.join('')).find((r) => /^v=DMARC1/i.test(r));
  const policy = dmarc ? (dmarc.match(/\bp\s*=\s*(\w+)/i) || [])[1]?.toLowerCase() : null;
  add({
    id: 'domain.dmarc',
    title: 'DMARC (what to do with fake email)',
    level: (dmarc && policy === 'none') || !hasMail ? 'low' : 'medium',
    status: dmarc && (policy === 'quarantine' || policy === 'reject') ? 'pass' : 'fail',
    summary: !dmarc
      ? 'There is no DMARC record'
      : policy === 'none'
        ? 'DMARC is set to p=none: it only watches and does not stop fake email yet'
        : `DMARC policy: p=${policy}`,
    why: 'DMARC tells other mail servers to reject email that fails SPF/DKIM. Gmail and Yahoo now expect it from businesses that send email.',
    fix: !dmarc
      ? hasMail
        ? `Add a TXT record named _dmarc.${domain} with: v=DMARC1; p=quarantine; rua=mailto:you@${domain}`
        : `Add a TXT record named _dmarc.${domain} with: v=DMARC1; p=reject (you send no email, so reject all of it)`
      : 'After checking the reports for a few weeks, change p=none to p=quarantine (and later p=reject).',
  });

  // 4. DKIM (we can only guess common selector names)
  if (hasMail) {
    const found = [];
    await pool(DKIM_SELECTORS, 6, async (sel) => {
      const r = await ask(() => dns.resolveTxt(`${sel}._domainkey.${domain}`));
      if (r.ok && r.data.some((x) => /p=/.test(x.join('')))) found.push(sel);
    });
    add({
      id: 'domain.dkim',
      title: 'DKIM (email signature)',
      status: 'info',
      summary: found.length
        ? `DKIM keys found (selector: ${found.join(', ')})`
        : 'No DKIM key found under the common names. It may still be set up under another name: check it in your email provider\'s panel',
    });
  }

  // 5. CAA
  const caa = await ask(() => dns.resolveCaa(domain));
  const cas = [...new Set((caa.data || []).map((c) => c.issue || c.issuewild).filter(Boolean))];
  add({
    id: 'domain.caa',
    title: 'CAA (who may issue your SSL certificate)',
    level: 'low',
    status: cas.length ? 'pass' : 'fail',
    summary: cas.length ? `Only these may issue certificates: ${cas.join(', ')}` : 'There is no CAA record, so any certificate authority may issue a certificate for your domain',
    why: 'A CAA record limits which companies can create SSL certificates for your domain.',
    fix: `Add a CAA record on ${domain}, for example: 0 issue "letsencrypt.org" (use the certificate company your host uses).`,
  });

  // 6. Domain expiry (RDAP)
  const rdapBase = ctx.opts.rdapBase || 'https://rdap.org/domain/';
  const rd = ctx.opts.offline
    ? { final: { text: '' } }
    : await ctx.client.follow(`${rdapBase}${domain}`, { headers: { accept: 'application/rdap+json, application/json' }, maxBytes: 500000, timeout: 10000 });
  let expiry = null;
  try {
    const j = JSON.parse(rd.final.text);
    const ev = (j.events || []).find((e) => /expiration/i.test(e.eventAction || ''));
    if (ev?.eventDate) expiry = new Date(ev.eventDate);
  } catch {
    /* no RDAP data */
  }
  if (!expiry || Number.isNaN(expiry.getTime())) {
    add({
      id: 'domain.expiry',
      title: 'Domain renewal date',
      status: 'skip',
      summary: ctx.opts.offline ? 'Skipped with --offline' : `Could not read the renewal date for ${domain} (the registry does not share it)`,
    });
  } else {
    const days = daysUntil(expiry);
    add({
      id: 'domain.expiry',
      title: 'Domain renewal date',
      level: days <= 14 ? 'high' : 'medium',
      status: days <= 30 ? 'fail' : 'pass',
      summary: days < 0 ? `${domain} expired on ${formatDate(expiry)}` : `${domain} is registered until ${formatDate(expiry)} (${plural(days, 'day')} left)`,
      why: 'If the domain expires, the website and the email stop working, and someone else can buy the name.',
      fix: 'Renew the domain now and turn on auto-renew at your registrar. If auto-renew is already on, check that the saved card still works.',
    });
  }

  // 7. Subdomain takeover: names that point to a deleted service
  const names = new Set([host]);
  if (host !== `www.${domain}`) names.add(`www.${domain}`);
  const texts = [ctx.page.text, ...(ctx.found.js || []).map((f) => f.text)];
  for (const t of texts) {
    for (const m of t.matchAll(URL_HOST)) {
      const h = m[1].toLowerCase();
      if (h !== domain && h.endsWith(`.${domain}`) && names.size < 12) names.add(h);
    }
  }
  const risky = [];
  await pool([...names], 4, async (name) => {
    const c = await ask(() => dns.resolveCname(name));
    const target = (c.data || [])[0]?.toLowerCase().replace(/\.$/, '');
    if (!target) return;
    const service = TAKEOVER.find(([re]) => re.test(target));
    const alive = await ask(() => dns.resolve4(target));
    if (!alive.ok && (alive.code === 'ENOTFOUND' || alive.code === 'ENODATA')) {
      risky.push({ name, target, level: CLAIMABLE.test(target) ? 'critical' : 'high', why: `points to ${target}, which no longer exists` });
      return;
    }
    if (service) {
      const r = await ctx.client.request(`https://${name}/`, { maxBytes: 50000, timeout: 8000 });
      const body = r.text || (await ctx.client.request(`http://${name}/`, { maxBytes: 50000, timeout: 8000 })).text;
      if (service[2].test(body || '')) risky.push({ name, target, level: 'critical', why: `points to ${service[1]} (${target}), but that ${service[1]} site was deleted` });
    }
  });
  const worst = risky.some((r) => r.level === 'critical') ? 'critical' : 'high';
  add({
    id: 'domain.takeover',
    title: 'Subdomain takeover',
    level: risky.length ? worst : 'critical',
    status: risky.length ? 'fail' : 'pass',
    summary: risky.length
      ? `${plural(risky.length, 'address', 'addresses')} point to a service that was deleted. Someone else can claim it and show their content on your domain`
      : `Checked ${plural(names.size, 'address', 'addresses')} on ${domain}: none point to a deleted service`,
    evidence: risky.map((r) => `${r.name} ${r.why}`),
    why: 'An attacker can create a site with that same name on the service and then serve phishing pages from your own domain.',
    fix: 'Delete the DNS record (CNAME) for that address, or create the site again on that service.',
  });
}
