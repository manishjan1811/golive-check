// Email and domain settings, read from public DNS and RDAP (the modern WHOIS).
import { promises as systemDns } from 'node:dns';
import { Resolver } from 'node:dns/promises';
import { baseDomain, platformSuffix, daysUntil, formatDate, plural, pool } from '../util.js';

export const group = { id: 'domain', name: 'Email & domain' };

// Subdomain takeover: which service a CNAME points to, and the page that service shows when the
// site behind it was deleted. Fingerprints adapted from projectdiscovery/nuclei-templates (MIT):
// http/takeovers/*.yaml, http/miscellaneous/microsoft-azure-error.yaml and
// dns/{azure,elasticbeanstalk}-takeover.yaml.
//   cname     the CNAME target (also the link host for broken-link hijacking in crawl.js)
//   page      test on the answer { status, headers, text, headerText } at the subdomain
//   link      the page test for links, when it differs (false: not used for links)
//   verify    the service asks for proof that you own the domain before it serves it, so a
//             "no site here" page is a dangling record to check by hand, not a proven takeover
//   nx        the names are first-come: when the CNAME target no longer exists (NXDOMAIN),
//             anyone can create it again
//   skip      CNAME targets that look similar but are not claimable
//   skipName  subdomains (the address we check) where the page means something else
//   ip        the service is used with an A record instead of a CNAME
//   follow    follow this many redirects before testing the page
const has = (...words) => (r) => words.every((w) => r.text.includes(w));
const hasAny = (...words) => (r) => words.some((w) => r.text.includes(w));
const BUCKET_GONE = has('The specified bucket does not exist', 'BucketName');
const AZURE_PAGE = hasAny('<title>Microsoft Azure Web App - Error 404</title>', 'Custom domain has not been configured inside Azure. See how to map an existing domain to resolve this.');
// Azure names are chosen by the customer, so a deleted one can be created again by anyone.
const AZURE_DNS = /\.(azure-api\.net|azure-mobile\.net|azurecontainer\.io|azurecr\.io|azuredatalakestore\.net|azurefd\.net|azurehdinsight\.net|database\.windows\.net|redis\.cache\.windows\.net|search\.windows\.net|servicebus\.windows\.net|visualstudio\.com|blob\.core\.windows\.net|web\.core\.windows\.net)$/;

export const TAKEOVER = [
  {
    service: 'GitHub Pages',
    cname: /\.github\.io$/,
    skipName: /(^|\.)(github\.com|github\.io|githubapp\.com)$/,
    verify: true,
    page: hasAny(
      "There isn't a GitHub Pages site here.",
      'For root URLs (like http://example.com/) you must provide an index.html file',
      'The site configured at this address does not contain the requested file.',
      'For root URLs (like <code>http://example.com/</code>)',
    ),
    // On a link, "does not contain the requested file" only means one missing page on a site that exists.
    link: has("There isn't a GitHub Pages site here."),
  },
  { service: 'Heroku', cname: /\.herokuapp\.com$|\.herokudns\.com$/, verify: true, page: (r) => /no-such-app|There's nothing here, yet/i.test(r.text) },
  { service: 'Vercel', cname: /\.vercel\.app$|cname\.vercel-dns\.com$/, verify: true, page: has('DEPLOYMENT_NOT_FOUND') },
  // A closed store keeps its myshopify.com name, so a link to one is not claimable either.
  { service: 'Shopify', cname: /\.myshopify\.com$/, verify: true, page: (r) => /Sorry, this shop is currently unavailable/i.test(r.text), link: false },
  {
    service: 'Microsoft Azure',
    cname: /\.azurewebsites\.net$|\.azurewebsites\.windows\.net$|\.cloudapp\.net$|\.cloudapp\.azure\.com$|\.trafficmanager\.net$/,
    nx: true,
    verify: true,
    page: (r) => (r.status === 404 && AZURE_PAGE(r)) || /404 Web Site not found/i.test(r.text),
    // On a link to name.azurewebsites.net this page means no app has that name, so anyone can create it.
    link: (r) => /404 Web Site not found/i.test(r.text),
  },
  { service: 'Microsoft Azure', cname: AZURE_DNS, nx: true },
  { service: 'AWS Elastic Beanstalk', cname: /^[a-z0-9_-]+\.(us|af|ap|ca|eu|me|sa|il)-(north|east|west|south|northeast|southeast|central)-[1-9]+\.elasticbeanstalk\.com$/, nx: true },
  {
    service: 'Amazon S3',
    cname: /\.s3[.-][\w.-]*amazonaws\.com$/,
    // Account-regional bucket names (name-<12-digit account>-<region>-an) can only be made by that account.
    skip: /^[a-z0-9][a-z0-9-]+-[0-9]{12}-[a-z0-9-]+-an\.s3\.[a-z0-9-]+\.amazonaws\.com$/,
    // Google Cloud Storage and Alibaba OSS answer with the same words.
    page: (r) => BUCKET_GONE(r) && !/x-guploader-uploadid|aliyunoss/.test(r.headerText),
  },
  { service: 'Wasabi', cname: /(^|\.)wasabisys\.com$/, page: (r) => r.headerText.includes('wasabis3') && BUCKET_GONE(r) },
  { service: 'Surge', cname: /\.surge\.sh$/, page: (r) => r.status === 404 && r.text.includes('project not found') },
  { service: 'Bitbucket', cname: /\.bitbucket\.io$/, page: (r) => r.text.includes('Repository not found') && r.headerText.includes('text/plain') },
  { service: 'Ghost', cname: /\.ghost\.io$/, page: (r) => r.status === 302 && /(offline|error)\.ghost\.org/.test(r.headerText) },
  { service: 'Pantheon', cname: /\.pantheonsite\.io$/, skipName: /apigee\.io/, page: has('The gods are wise, but do not know of the site which you seek.') },
  {
    service: 'WordPress.com',
    cname: /\.wordpress\.com$/,
    page: (r) => has('Do you want to register', '.wordpress.com</em> doesn&#8217;t&nbsp;exist')(r) && !r.text.includes('cannot be registered'),
  },
  { service: 'Strikingly', cname: /(^|\.)strikinglydns\.com$|\.strikingly\.com$/, page: has("But if you're looking to build your own website", "you've come to the right place.") },
  { service: 'Help Scout', cname: /\.helpscoutdocs\.com$/, page: has('No settings were found for this company:') },
  { service: 'ReadMe', cname: /\.readme\.io$|(^|\.)readmessl\.com$/, page: has('Project doesnt exist... yet!') },
  { service: 'Read the Docs', cname: /(^|\.)readthedocs\.(io|org)$/, page: has('unknown to Read the Docs') },
  { service: 'ngrok', cname: /\.ngrok\.io$/, page: hasAny('ngrok.io not found', 'Tunnel *.ngrok.io not found') },
  { service: 'Agile CRM', cname: /(^|\.)agilecrm\.com$/, page: has('Sorry, this page is no longer available.') },
  { service: 'Anima', cname: /(^|\.)animaapp\.io$/, page: has("If this is your website and you've just created it, try refreshing in a minute") },
  { service: 'Campaign Monitor', cname: /(^|\.)createsend\.com$/, follow: 1, page: has('Email Newsletter Software', 'css.createsend1.com') },
  { service: 'Canny', cname: /(^|\.)canny\.io$/, page: has('Company Not Found', 'There is no such company. Did you enter the right URL?') },
  { service: 'Cargo', cname: /(^|\.)cargocollective\.com$/, page: has("If you're moving your domain away from Cargo you must make this configuration through your registrar's DNS control panel.") },
  { service: 'Gemfury', cname: /(^|\.)furyns\.com$/, page: (r) => (r.headers.location || '').startsWith('https://gemfury.com/404') },
  { service: 'LaunchRock', cname: /(^|\.)launchrock\.com$/, page: has("It looks like you may have taken a wrong turn somewhere. Don't worry...it happens to all of us.") },
  { service: 'Pingdom', cname: /(^|\.)pingdom\.com$/, page: hasAny('Public Report Not Activated', 'This public report page has not been activated by the user') },
  { service: 'Short.io', cname: /(^|\.)short\.io$/, page: has('Link does not exist', 'This domain is not configured on Short.io') },
  { service: 'JetBrains YouTrack', cname: /(^|\.)myjetbrains\.com$/, page: has('is not a registered InCloud YouTrack.') },
  { service: 'Worksites', cname: /(^|\.)worksites\.net$/, ip: '69.164.223.206', page: (r) => r.status === 404 && has('Company Not Found', 'worksites.net')(r) },
];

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
const METHODS = ['resolveMx', 'resolveTxt', 'resolveCaa', 'resolveCname', 'resolve4', 'resolve6'];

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
    const r = await findTakeover(name, { dns, client: ctx.client });
    if (r) risky.push(r);
  });
  const proven = risky.filter((r) => !r.verify);
  const toVerify = risky.filter((r) => r.verify);
  const worst = proven.some((r) => r.level === 'critical') ? 'critical' : 'high';
  const n = toVerify.length;
  add({
    id: 'domain.takeover',
    title: 'Subdomain takeover',
    level: risky.length ? worst : 'critical',
    status: risky.length ? 'fail' : 'pass',
    summary: proven.length
      ? `${plural(proven.length, 'address', 'addresses')} point to a service that was deleted. Someone else can claim it and show their content on your domain${n ? ` (and ${n} more to verify)` : ''}`
      : n
        ? `Dangling DNS record: please verify. ${plural(n, 'address', 'addresses')} point to a service that shows its "no site here" page`
        : `Checked ${plural(names.size, 'address', 'addresses')} on ${domain}: none point to a deleted service`,
    evidence: [...proven, ...toVerify].map((r) => `${r.name} ${r.why}`),
    why: proven.length
      ? 'An attacker can create a site with that same name on the service and then serve phishing pages from your own domain.'
      : 'The address still points to that service, but no site answers there. These services usually ask for proof that you own the domain before anyone can use it, so check by hand whether someone else could claim it.',
    fix: 'Delete the DNS record (CNAME) for that address, or create the site again on that service.',
  });
}

const NXDOMAIN = 'ENOTFOUND';

/** The answer at name, as { status, headers, text, headerText }: https first, http when https cannot connect. */
async function fetchPage(client, name, follow = 0) {
  const get = async (url) => (follow ? (await client.follow(url, { maxBytes: 50000, timeout: 8000 }, follow)).final : client.request(url, { maxBytes: 50000, timeout: 8000 }));
  let r = await get(`https://${name}/`);
  if (!r.status) r = await get(`http://${name}/`);
  const headers = r.headers || {};
  return {
    status: r.status || 0,
    headers,
    text: r.text || '',
    headerText: Object.entries(headers).map(([k, v]) => `${k}: ${v}`).join('\n').toLowerCase(),
  };
}

/**
 * Does `name` point to a deleted service? Returns { name, target, service, level, verify, why } or null.
 * Only GET requests to the name itself, plus DNS lookups.
 */
export async function findTakeover(name, { dns, client }) {
  const c = await ask(() => dns.resolveCname(name));
  const target = (c.data || [])[0]?.toLowerCase().replace(/\.$/, '');
  const pageMatch = async (service) => {
    if (!service.page) return false;
    return service.page(await fetchPage(client, name, service.follow));
  };
  const hit = (service, where) => ({
    name,
    target: where,
    service: service.service,
    level: service.verify ? 'high' : 'critical',
    verify: !!service.verify,
    why: service.verify
      ? `points to ${service.service} (${where}), which shows its "no site here" page. Dangling DNS record: please verify that nobody else can claim it`
      : `points to ${service.service} (${where}), but that ${service.service} site was deleted`,
  });

  if (!target) {
    // A few services are used with an A record instead of a CNAME.
    const a = await ask(() => dns.resolve4(name));
    const service = a.ok && TAKEOVER.find((t) => t.ip && a.data.includes(t.ip));
    if (service && (await pageMatch(service))) return hit(service, service.ip);
    return null;
  }
  const service = TAKEOVER.find((t) => t.cname.test(target) && !t.skip?.test(target) && !t.skipName?.test(name));
  const alive = await ask(() => dns.resolve4(target));
  if (!alive.ok && alive.code === NXDOMAIN) {
    const claimable = !!service?.nx;
    return {
      name,
      target,
      service: service?.service || null,
      level: claimable ? 'critical' : 'high',
      verify: false,
      why: `points to ${target}, which no longer exists${claimable ? ` (anyone can create that ${service.service} name again)` : ''}`,
    };
  }
  if (!alive.ok && alive.code === 'ENODATA') {
    // The name exists but has no IPv4 address: fine when it has an IPv6 one.
    const v6 = await ask(() => dns.resolve6(target));
    if (!v6.ok && (v6.code === 'ENODATA' || v6.code === NXDOMAIN)) {
      return { name, target, service: service?.service || null, level: 'high', verify: false, why: `points to ${target}, which has no address any more` };
    }
  }
  if (service && (await pageMatch(service))) return hit(service, target);
  return null;
}
