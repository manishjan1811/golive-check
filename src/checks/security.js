import { meta } from '../html.js';
import { NOTES, plural } from '../util.js';

export const group = { id: 'security', name: 'Security settings' };

const HEADERS_LEARN = `${NOTES}/header-analyzer.html`;
const SEE_FIX = 'Add the header. The copy-paste header fix in the HTML report has it ready for your host.';

export function parseCsp(value) {
  const out = {};
  for (const part of String(value).split(';')) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (!tokens.length) continue;
    const name = tokens.shift().toLowerCase();
    if (!(name in out)) out[name] = tokens.map((t) => t.toLowerCase());
  }
  return out;
}

export function parseCookie(line) {
  const parts = line.split(';').map((p) => p.trim());
  const [pair, ...attrs] = parts;
  const name = pair.split('=')[0].trim();
  const a = {};
  for (const x of attrs) {
    const [k, ...v] = x.split('=');
    a[k.trim().toLowerCase()] = v.join('=').trim() || true;
  }
  return { name, attrs: a };
}

const SENSITIVE_COOKIE = /sess|^sid$|auth|token|jwt|login|remember|connect\.sid/i;
// Cookies set by load balancers, CDNs and bot checks. They hold no login, so a missing flag matters less.
export const INFRA_COOKIE = /^(AWSALB|AWSALBCORS|AWSALBTG|AWSALBTGCORS|AWSELB|AWSELBCORS|__cf_bm|_cfuvid|cf_clearance|__cfruid|ARRAffinity|ARRAffinitySameSite|BIGipServer.*|TS01[0-9a-f]*|incap_ses_.*|visid_incap_.*|nlbi_.*|ak_bmsc|bm_sv|_abck|bm_sz|SERVERID|ROUTEID|X-Mapping-.*)$/;

const DEBUG_SIGNS = [
  [/Traceback \(most recent call last\)/, 'a Python error trace'],
  [/you have <code>DEBUG = True<\/code>|DEBUG = True in your Django settings/, 'the Django debug page'],
  [/Werkzeug Debugger|werkzeug\.exceptions/, 'the Flask (Werkzeug) debugger'],
  [/Whoops! There was an error|laravel\/framework\/src|Symfony\\Component\\[A-Z]/, 'the Laravel / Symfony debug page'],
  [/<b>(?:Fatal error|Warning|Parse error|Notice|Deprecated)<\/b>:[^\n]{0,300}? on line <b>\d+/i, 'a PHP error message'],
  [/at [\w.$<>]+ \((?:\/|[A-Z]:\\)[^)\n]*node_modules[^)\n]*\)/, 'a Node.js error trace'],
  [/Server Error in '\/' Application|ASP\.NET is configured to show verbose error/, 'the ASP.NET error page'],
  [/ActionController::RoutingError|Rails\.root:/, 'the Rails debug page'],
  [/Unhandled Runtime Error|webpack-internal:\/\//, 'the Next.js development error overlay'],
];

export async function run(ctx, add) {
  const h = ctx.page.headers;
  const missing = (name, value) => ctx.missingHeaders.push([name, value]);

  // 1. HSTS
  if (ctx.https) {
    const v = h['strict-transport-security'];
    const age = v ? Number((v.match(/max-age\s*=\s*"?(\d+)/i) || [])[1] || 0) : 0;
    if (!v) missing('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    add({
      id: 'security.hsts',
      title: 'HSTS (always use HTTPS)',
      level: 'medium',
      status: v && age >= 15552000 ? 'pass' : 'fail',
      summary: !v
        ? 'The Strict-Transport-Security header is missing'
        : age < 15552000
          ? `max-age is only ${plural(Math.round(age / 86400), 'day')}`
          : `Strict-Transport-Security: ${v}`,
      why: 'It tells browsers to always use HTTPS for your site, even when someone clicks an old http:// link.',
      fix: !v ? SEE_FIX : 'Raise max-age to at least 15552000 (180 days). 31536000 (1 year) is the usual value.',
      learn: HEADERS_LEARN,
    });
  }

  // 2. Content-Security-Policy
  const cspHeader = h['content-security-policy'];
  const csp = cspHeader || meta(ctx.doc, 'content-security-policy');
  if (!csp) {
    missing('Content-Security-Policy-Report-Only', '');
    add({
      id: 'security.csp',
      title: 'Content-Security-Policy',
      level: 'medium',
      status: 'fail',
      summary: h['content-security-policy-report-only']
        ? 'Only a Report-Only policy is set, so nothing is blocked yet'
        : 'The Content-Security-Policy header is missing',
      why: 'A CSP is the strongest guard against XSS: it tells the browser which scripts are allowed to run.',
      fix: 'Start with the Report-Only policy in the copy-paste fix. It was built from the files your page really loads.',
      learn: HEADERS_LEARN,
    });
  } else {
    const d = parseCsp(csp);
    const scriptSrc = d['script-src'] || d['default-src'];
    const weak = [];
    if (!scriptSrc) weak.push('it has no script-src or default-src, so any script can run');
    else {
      const hasNonce = scriptSrc.some((t) => /^'(nonce-|sha256-|sha384-|sha512-)/.test(t));
      const strictDynamic = scriptSrc.includes("'strict-dynamic'");
      if (scriptSrc.includes("'unsafe-inline'") && !hasNonce) weak.push("script-src allows 'unsafe-inline'");
      if (!strictDynamic && scriptSrc.some((t) => ['*', 'https:', 'http:', 'data:'].includes(t)))
        weak.push('script-src allows scripts from any website');
    }
    add({
      id: 'security.csp',
      title: 'Content-Security-Policy',
      level: weak.length ? 'low' : 'medium',
      status: weak.length ? 'fail' : 'pass',
      summary: weak.length ? `A CSP is set, but ${weak.join(' and ')}` : `A CSP is set${cspHeader ? '' : ' (with a meta tag)'}`,
      evidence: [csp.length > 220 ? `${csp.slice(0, 220)}…` : csp],
      why: 'With these gaps, the CSP will not stop an XSS attack.',
      fix: "Remove 'unsafe-inline' and wildcards from script-src. Use nonces or hashes for the inline scripts you need.",
      learn: HEADERS_LEARN,
    });
  }

  // 3. Clickjacking
  const xfo = (h['x-frame-options'] || '').trim().toUpperCase();
  const frameAncestors = cspHeader && /frame-ancestors/i.test(cspHeader);
  const framed = xfo === 'DENY' || xfo === 'SAMEORIGIN' || frameAncestors;
  if (!framed) missing('X-Frame-Options', 'SAMEORIGIN');
  add({
    id: 'security.frames',
    title: 'Clickjacking protection',
    level: 'medium',
    status: framed ? 'pass' : 'fail',
    summary: framed
      ? frameAncestors
        ? 'CSP frame-ancestors is set'
        : `X-Frame-Options: ${xfo}`
      : 'Any website can show your page inside a frame',
    why: 'An attacker can load your site in a hidden frame and trick visitors into clicking buttons they cannot see.',
    fix: SEE_FIX,
    learn: HEADERS_LEARN,
  });

  // 4. nosniff
  const nosniff = (h['x-content-type-options'] || '').toLowerCase().includes('nosniff');
  if (!nosniff) missing('X-Content-Type-Options', 'nosniff');
  add({
    id: 'security.nosniff',
    title: 'X-Content-Type-Options',
    level: 'low',
    status: nosniff ? 'pass' : 'fail',
    summary: nosniff ? 'X-Content-Type-Options: nosniff' : 'The X-Content-Type-Options header is missing',
    why: 'Stops browsers from guessing file types, which can turn an uploaded file into a script.',
    fix: SEE_FIX,
    learn: HEADERS_LEARN,
  });

  // 5. Referrer-Policy
  const ref = (h['referrer-policy'] || '').toLowerCase();
  const refWeak = /unsafe-url|no-referrer-when-downgrade/.test(ref);
  if (!ref) missing('Referrer-Policy', 'strict-origin-when-cross-origin');
  add({
    id: 'security.referrer',
    title: 'Referrer-Policy',
    level: 'low',
    status: ref && !refWeak ? 'pass' : 'fail',
    summary: !ref ? 'The Referrer-Policy header is missing' : refWeak ? `Referrer-Policy: ${ref} sends full page addresses to other sites` : `Referrer-Policy: ${ref}`,
    why: 'Page addresses can contain private data (search terms, reset tokens). This header limits what other sites see.',
    fix: refWeak ? 'Use strict-origin-when-cross-origin.' : SEE_FIX,
    learn: HEADERS_LEARN,
  });

  // 6. Permissions-Policy
  const pp = h['permissions-policy'];
  if (!pp) missing('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  add({
    id: 'security.permissions',
    title: 'Permissions-Policy',
    level: 'low',
    status: pp ? 'pass' : 'fail',
    summary: pp ? 'Permissions-Policy is set' : 'The Permissions-Policy header is missing',
    why: 'Turns off browser features you do not use (camera, microphone, location), so injected code cannot use them either.',
    fix: `${SEE_FIX} If your site needs one of these features, remove it from the list.`,
    learn: HEADERS_LEARN,
  });

  // 7. Cookies
  const all = ctx.chain.flatMap((r) => r.cookies || []);
  const problems = [];
  let serious = false;
  for (const line of all) {
    const c = parseCookie(line);
    const issues = [];
    const infra = INFRA_COOKIE.test(c.name);
    if (ctx.https && !c.attrs.secure) {
      issues.push('no Secure');
      if (!infra) serious = true;
    }
    if (SENSITIVE_COOKIE.test(c.name) && !c.attrs.httponly) {
      issues.push('no HttpOnly');
      serious = true;
    }
    if (!c.attrs.samesite) issues.push('no SameSite');
    if (issues.length) problems.push(`${c.name}: ${issues.join(', ')}${infra ? ' (load balancer / CDN cookie, no login inside)' : ''}`);
  }
  add({
    id: 'security.cookies',
    title: 'Cookie settings',
    level: serious ? 'medium' : 'low',
    status: problems.length ? 'fail' : 'pass',
    summary: !all.length
      ? 'No cookies are set on the home page'
      : problems.length
        ? `${plural(problems.length, 'cookie')} without safe settings`
        : `${plural(all.length, 'cookie')}, all with safe settings`,
    evidence: problems.slice(0, 8),
    why: 'Secure keeps cookies off plain http://, HttpOnly hides login cookies from scripts (and from XSS), SameSite helps stop CSRF.',
    fix: 'Set cookies with: Secure; HttpOnly; SameSite=Lax (use SameSite=None; Secure only for cookies that must work across sites).',
    learn: `${NOTES}/pages/web/session-flaws.html`,
  });

  // 8. CORS
  const evil = 'https://golive-check.invalid';
  const probe = await ctx.client.request(ctx.page.url, { headers: { origin: evil, accept: 'text/html' }, maxBytes: 2000 });
  const acao = probe.headers['access-control-allow-origin'];
  const creds = (probe.headers['access-control-allow-credentials'] || '').toLowerCase() === 'true';
  let corsStatus = 'pass';
  let corsLevel = 'high';
  let corsSummary = acao ? `Access-Control-Allow-Origin: ${acao}` : 'Other websites cannot read your pages';
  if ((acao === evil || acao === 'null') && creds) {
    corsStatus = 'fail';
    corsSummary = 'Any website can read your pages as the logged-in visitor (the Origin is copied back, with credentials allowed)';
  } else if (acao === evil) {
    corsStatus = 'fail';
    corsLevel = 'low';
    corsSummary = 'The server copies back any Origin it is sent';
  }
  add({
    id: 'security.cors',
    title: 'CORS (who can read your pages)',
    level: corsLevel,
    status: probe.error ? 'skip' : corsStatus,
    summary: probe.error ? `Could not test: ${probe.error}` : corsSummary,
    evidence: acao ? [`Sent Origin: ${evil}`, `Got Access-Control-Allow-Origin: ${acao}${creds ? ' and Allow-Credentials: true' : ''}`] : [],
    why: 'If any site can read responses with the visitor\'s cookies, a malicious page can steal their data.',
    fix: 'Only allow your own domains in Access-Control-Allow-Origin. Never copy the Origin header back blindly.',
    learn: HEADERS_LEARN,
  });

  // 9. Software versions
  const leaks = [];
  if (h.server && /\d/.test(h.server)) leaks.push(`Server: ${h.server}`);
  for (const k of ['x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version']) if (h[k]) leaks.push(`${k}: ${h[k]}`);
  const gen = meta(ctx.doc, 'generator');
  if (gen && /\d/.test(gen)) leaks.push(`<meta name="generator" content="${gen}">`);
  add({
    id: 'security.versions',
    title: 'Software versions',
    level: 'low',
    status: leaks.length ? 'fail' : 'pass',
    summary: leaks.length ? 'The site tells everyone which software (and version) it runs' : 'No software versions are shown',
    evidence: leaks,
    why: 'Attackers use version numbers to look up known bugs for that exact version.',
    fix: 'nginx: server_tokens off;  PHP: expose_php = Off;  Express: app.disable("x-powered-by");  Next.js: poweredByHeader: false;  WordPress: remove the generator tag.',
  });

  // 9b. Software that no longer gets security fixes
  const eol = [];
  const php = (`${h['x-powered-by'] || ''} ${h.server || ''}`.match(/PHP\/(\d+)\.(\d+)/i) || []);
  if (php[1]) {
    const v = Number(php[1]) + Number(php[2]) / 100;
    if (v < 8.02) eol.push(`PHP ${php[1]}.${php[2]} gets no security fixes any more (PHP 8.1 ended in December 2025)`);
    else if (v < 8.03 && Date.now() < Date.parse('2027-01-01')) eol.push(`PHP ${php[1]}.${php[2]} stops getting security fixes on 31 December 2026`);
  }
  if (/Apache\/2\.2\./i.test(h.server || '')) eol.push('Apache 2.2 gets no security fixes since 2018');
  if (/Microsoft-IIS\/(6|7|7\.5|8|8\.5)\b/i.test(h.server || '')) eol.push(`${h.server} runs on a Windows Server version that gets no security fixes`);
  if (eol.length || php[1]) {
    const soon = eol.length && eol.every((x) => x.includes('stops getting'));
    add({
      id: 'security.eol',
      title: 'Server software still supported',
      level: soon ? 'low' : 'high',
      status: eol.length ? 'fail' : 'pass',
      summary: eol.length ? eol[0] : `PHP ${php[1]}.${php[2]} still gets security fixes`,
      evidence: eol.slice(1),
      why: 'Unsupported software keeps its known security bugs forever, and attackers scan for exactly these versions.',
      fix: 'Upgrade to a supported version (PHP 8.3 or newer); most hosts let you switch PHP versions in the control panel. Test the site after switching.',
    });
  }

  // 10. Debug details on error pages
  let debug = null;
  for (const [re, name] of DEBUG_SIGNS) {
    if (re.test(ctx.notFound?.text || '') || re.test(ctx.page.text)) {
      debug = name;
      break;
    }
  }
  add({
    id: 'security.debug',
    title: 'Debug details on error pages',
    level: 'high',
    status: debug ? 'fail' : 'pass',
    summary: debug ? `A page shows ${debug}` : 'Error pages do not show code or debug details',
    why: 'Debug pages show file paths, code and sometimes passwords. Production sites must hide them.',
    fix: 'Turn off debug mode in production (DEBUG=False, APP_DEBUG=false, display_errors=Off, NODE_ENV=production).',
  });

  // 11. security.txt
  const st = await ctx.client.request(`${ctx.origin}/.well-known/security.txt`, { maxBytes: 20000 });
  const stOk = st.status === 200 && /^\s*contact\s*:/im.test(st.text) && !/<html/i.test(st.text);
  const expires = stOk ? (st.text.match(/^\s*expires\s*:\s*(.+)$/im) || [])[1] : null;
  const expired = expires && !Number.isNaN(Date.parse(expires)) && Date.parse(expires) < Date.now();
  add({
    id: 'security.txt',
    title: 'security.txt (how to report bugs)',
    level: 'low',
    status: stOk && !expired ? 'pass' : 'fail',
    summary: !stOk ? 'There is no /.well-known/security.txt' : expired ? `security.txt expired on ${expires.trim()}` : 'security.txt is in place',
    why: 'It tells security researchers how to report a bug to you privately, instead of posting it publicly.',
    fix: 'Create /.well-known/security.txt with two lines: "Contact: mailto:security@yourdomain" and "Expires:" with a date up to one year ahead.',
  });
}
