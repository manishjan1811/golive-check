import { certInfo, certProblem, acceptsOldTls } from '../tls.js';
import { baseDomain, platformSuffix, daysUntil, formatDate, shortPath, plural } from '../util.js';

export const group = { id: 'https', name: 'HTTPS & domain' };

export async function run(ctx, add) {
  const { page, chain, client } = ctx;

  const ok = page.status >= 200 && page.status < 400;
  add({
    id: 'https.loads',
    title: 'Home page',
    level: 'critical',
    status: ok ? 'pass' : 'fail',
    summary: ok ? `${page.status} in ${page.ms} ms` : `The page answered with error ${page.status}`,
    why: 'Visitors and Google must be able to open the page.',
    fix: 'Check your hosting dashboard and the latest deploy log.',
  });

  if (ctx.local) {
    add({
      id: 'https.local',
      title: 'HTTPS and certificate',
      status: 'skip',
      summary: 'This is a local address, so HTTPS checks are skipped. Run GoLive Check again on the live domain.',
    });
    return;
  }

  // 1. HTTPS is used
  add({
    id: 'https.enabled',
    title: 'HTTPS',
    level: 'high',
    status: ctx.https ? 'pass' : 'fail',
    summary: ctx.https
      ? 'The page opens over https://'
      : `The page opened over plain http://${ctx.httpsError ? ` (https:// failed: ${ctx.httpsError})` : ''}`,
    why: 'Without HTTPS, browsers show "Not secure", and passwords and form data travel in plain text.',
    fix: 'Turn on HTTPS in your hosting panel. Free certificates from Let\'s Encrypt are built into almost every host.',
  });

  // 2. Certificate
  const port = ctx.https ? Number(ctx.url.port || 443) : 443;
  const cert = await certInfo(ctx.host, port, ctx.opts.timeout * 1000);
  if (!cert.ok) {
    if (ctx.https) {
      add({ id: 'https.cert', title: 'SSL certificate', level: 'critical', status: 'skip', summary: `Could not read the certificate: ${cert.error}` });
    }
  } else if (!cert.authorized) {
    add({
      id: 'https.cert',
      title: 'SSL certificate',
      level: 'critical',
      status: 'fail',
      summary: `Browsers will block the site: ${certProblem(cert.error)}`,
      evidence: [`Issued by ${cert.issuer} for ${cert.subject || 'unknown'}`],
      why: 'Visitors see a full-page security warning and most of them leave.',
      fix: 'Re-issue the certificate in your hosting panel for this exact domain (and www), and make sure the full chain is installed.',
    });
  } else {
    const days = cert.validTo ? daysUntil(cert.validTo) : null;
    const level = days !== null && days <= 7 ? 'high' : 'medium';
    add({
      id: 'https.cert',
      title: 'SSL certificate',
      level,
      status: days !== null && days <= 20 ? 'fail' : 'pass',
      summary:
        days === null
          ? `Valid, issued by ${cert.issuer}`
          : `Valid until ${formatDate(cert.validTo)} (${plural(days, 'day')} left), issued by ${cert.issuer}`,
      why: 'An expired certificate takes the whole site down with a browser warning.',
      fix: 'Check that auto-renewal is on in your hosting panel, or renew the certificate now.',
    });
  }

  // 2b. Old TLS versions
  if (ctx.https && cert.ok) {
    const old = await acceptsOldTls(ctx.host, port, Math.min(ctx.opts.timeout * 1000, 8000));
    if (old.ok) {
      add({
        id: 'https.old-tls',
        title: 'Old TLS 1.0 / 1.1 turned off',
        level: 'medium',
        status: old.accepted ? 'fail' : 'pass',
        summary: old.accepted
          ? `The server still accepts ${old.protocol}, which has known weaknesses`
          : `TLS 1.0 and 1.1 are refused${cert.protocol ? ` (it uses ${cert.protocol})` : ''}`,
        why: 'Browsers dropped TLS 1.0 and 1.1 in 2020. Card payment rules (PCI DSS) do not allow them either.',
        fix: 'Allow only TLS 1.2 and 1.3 in your server or CDN settings (nginx: ssl_protocols TLSv1.2 TLSv1.3;).',
      });
    }
  }

  // 3. http:// moves to https://
  if (ctx.https && !ctx.url.port) {
    const httpUrl = `http://${ctx.url.host}${ctx.url.pathname}`;
    const r = await client.request(httpUrl, { maxBytes: 20000, timeout: 8000 });
    let status;
    let summary;
    if (r.error) {
      status = 'pass';
      summary = `Plain http:// does not answer (${r.error}), so nobody lands on an unencrypted page`;
    } else if (r.status >= 300 && r.status < 400 && r.location?.startsWith('https://')) {
      status = 'pass';
      summary = `http:// redirects to https:// (${r.status})`;
    } else if (r.status >= 300 && r.status < 400) {
      status = 'fail';
      summary = `http:// redirects to ${r.location}, which is not https://`;
    } else {
      status = 'fail';
      summary = `${httpUrl} answers without moving to https:// (status ${r.status})`;
    }
    add({
      id: 'https.redirect',
      title: 'http:// to https:// redirect',
      level: 'medium',
      status,
      summary,
      why: 'People who type the address without https:// get an unencrypted page.',
      fix: 'Turn on "Force HTTPS" (sometimes called "Always use HTTPS") in your hosting or Cloudflare panel.',
    });
  }

  // 4. Redirect chain
  const hops = chain.length - 1;
  add({
    id: 'https.chain',
    title: 'Redirect chain',
    level: 'low',
    status: hops > 2 ? 'fail' : 'pass',
    summary: hops === 0 ? 'No redirects' : `${plural(hops, 'redirect')}: ${chain.map((c) => c.url).join(' → ')}`,
    why: 'Every extra redirect adds a delay before the page starts to load.',
    fix: 'Link straight to the final address, and make old addresses redirect there in one step.',
  });

  // 5. www and non-www
  const base = baseDomain(ctx.host);
  let alt = null;
  if (platformSuffix(ctx.host)) alt = null;
  else if (ctx.host === `www.${base}`) alt = base;
  else if (ctx.host === base && !/^[\d.]+$/.test(base)) alt = `www.${base}`;
  if (alt) {
    const r = await client.request(`${ctx.url.protocol}//${alt}/`, { maxBytes: 20000, timeout: 8000 });
    let status = 'pass';
    let summary;
    let level = 'low';
    if (r.error) {
      status = 'fail';
      summary = `${alt} does not open (${r.error})`;
    } else if (r.status >= 300 && r.status < 400 && r.location && new URL(r.location).hostname === ctx.host) {
      summary = `${alt} redirects to ${ctx.host}`;
    } else if (r.status >= 300 && r.status < 400) {
      summary = `${alt} redirects to ${r.location}`;
    } else {
      status = 'fail';
      summary = `Both ${ctx.host} and ${alt} show the site (no redirect)`;
    }
    add({
      id: 'https.www',
      title: 'www and non-www',
      level,
      status,
      summary,
      why: 'Some people type www, some do not. Both should work, and one should redirect to the other so Google sees one site.',
      fix: `Add both ${ctx.host} and ${alt} in your hosting panel and set one to redirect to the other.`,
    });
  }

  // 6. Mixed content
  if (ctx.https) {
    const heavy = [];
    const light = [];
    for (const s of ctx.doc.scripts) if (/^http:\/\//i.test(s.attrs.src || '')) heavy.push(`<script src="${s.attrs.src}">`);
    for (const t of ctx.doc.tags) {
      const a = t.attrs;
      if (t.name === 'link' && /stylesheet/i.test(a.rel || '') && /^http:\/\//i.test(a.href || '')) heavy.push(`<link href="${a.href}">`);
      if (t.name === 'iframe' && /^http:\/\//i.test(a.src || '')) heavy.push(`<iframe src="${a.src}">`);
      if (t.name === 'form' && /^http:\/\//i.test(a.action || '')) heavy.push(`<form action="${a.action}">`);
      if (['img', 'audio', 'video', 'source'].includes(t.name) && /^http:\/\//i.test(a.src || '')) light.push(`<${t.name} src="${shortPath(a.src)}">`);
    }
    add({
      id: 'https.mixed',
      title: 'Mixed content (http:// files)',
      level: heavy.length ? 'high' : 'low',
      status: heavy.length || light.length ? 'fail' : 'pass',
      summary: heavy.length || light.length ? `${plural(heavy.length + light.length, 'file')} still load over plain http://` : 'Everything loads over https://',
      evidence: [...heavy, ...light].slice(0, 8),
      why: 'Browsers block http:// scripts, styles and frames on an https:// page, so parts of the page break. Forms that post to http:// send data unencrypted.',
      fix: 'Change those links to https:// (or to a path that starts with /).',
    });
  }
}
