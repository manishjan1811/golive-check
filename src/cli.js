import { parseArgs } from 'node:util';
import { writeFileSync, readFileSync, existsSync } from 'node:fs';
import { relative, resolve, isAbsolute } from 'node:path';
import { Resolver } from 'node:dns/promises';
import { scan, ScanError, GROUPS, summarize } from './scan.js';
import { parseRules, applyRules, shouldFail } from './rules.js';
import { findChrome, htmlToPdf, browserSupported } from './browser.js';
import { tmpdir } from 'node:os';
import { join, extname } from 'node:path';
import { compareReports } from './compare.js';
import { renderTerminal, palette } from './report/terminal.js';
import { renderHtml } from './report/html.js';
import { renderMarkdown } from './report/markdown.js';
import { VERSION, LEVELS } from './util.js';

const GROUP_IDS = GROUPS.map((g) => g.id);

const HELP = `
GoLive Check ${VERSION}
Check a website before it goes live: HTTPS, security headers, leaked files,
keys in JavaScript, SEO, privacy (India DPDP) and right-to-left layout.

Usage
  golive-check <website> [options]

Examples
  golive-check example.com
  golive-check https://staging.example.com --deep
  golive-check example.com --prepared-by "Your Agency" --fail-on medium

Options
  --deep                 Also test the Supabase / Firebase rules found in the site's code
                         (read-only: it counts rows and files, never downloads them)
  --html <file>          Where to save the HTML report
                         (default: golive-report-<site>.html in this folder)
  --no-html              Do not save an HTML report
  --json <file>          Save every result as JSON ("-" prints JSON instead of the summary)
  --compare <file|site>  Compare with an earlier --json report (what got fixed, what is
                         new), or with another site, for example your staging site
  --md <file>            Save a short Markdown summary
  --fail-on <level>      Exit with code 1 when a problem at this level or worse is found:
                         critical, high (default), medium, low or none
  --rules <file>         A rules file: one "check-id<TAB>IGNORE|WARN|FAIL<TAB>(reason)" per
                         line to ignore a check, never fail on it, or always fail on it
  --only <groups>        Run only some groups, comma separated:
                         ${GROUP_IDS.join(', ')}
  --prepared-by <name>   Your name or company, shown on the HTML report
  --prepared-for <name>  Your client's name, shown on the HTML report
  --pdf <file>           Also save the report as a PDF (uses Chrome)

White-label report
  --brand-name <name>    Your agency name in place of GoLive Check
  --brand-logo <file>    Your logo (PNG, JPG, WebP or SVG, up to 400 KB)
  --brand-color <#hex>   Your brand colour, for example #0a66c2
  --brand-url <url>      Your website, linked from the report
  --no-credit            Leave out "Made with GoLive Check" 
  --pages <number>       How many pages to read for the All pages and Speed checks
                         (default 25, up to 200; 0 = only the home page)
  --browser              Also open the page in headless Chrome like a phone: JavaScript
                         errors, Core Web Vitals, tracking cookies, layout, contrast and a
                         screenshot for the report (needs Chrome, Edge or Chromium)
  --chrome <path>        Where Chrome is, if it is not found by itself
  --psi                  Also get Google PageSpeed scores (Core Web Vitals). Needs a free
                         API key: --psi-key <key> or the PAGESPEED_API_KEY variable
  --max-js <number>      How many JavaScript files to read (default 40)
  --exposures <mode>     Extra leaked-file, debug-page and installer probes: default (at most
                         60 requests, picked for the site's stack), full (all of them) or off
  --timeout <seconds>    Time limit for each request (default 15)
  --offline              Use no outside services (osv.dev, rdap.org, wordpress.org,
                         public DNS, links to other sites, PageSpeed): only your site
  --dns <servers>        DNS servers for the email checks (default 1.1.1.1,8.8.8.8,
                         so new records show at once). "system" uses your computer's
  --insecure             Keep going even if the SSL certificate is broken
  -q, --quiet            Print only the score and the must-fix list
  --no-color             Turn off colours
  -v, --version          Show the version
  -h, --help             Show this help

Only check websites you own or have permission to test.
Exit codes: 0 = nothing at the --fail-on level, 1 = problems found, 2 = could not run.
`;

const OPTIONS = {
  deep: { type: 'boolean' },
  html: { type: 'string' },
  'no-html': { type: 'boolean' },
  json: { type: 'string' },
  md: { type: 'string' },
  compare: { type: 'string' },
  'fail-on': { type: 'string', default: 'high' },
  rules: { type: 'string' },
  only: { type: 'string' },
  'prepared-by': { type: 'string' },
  'prepared-for': { type: 'string' },
  pdf: { type: 'string' },
  'brand-name': { type: 'string' },
  'brand-logo': { type: 'string' },
  'brand-color': { type: 'string' },
  'brand-url': { type: 'string' },
  'no-credit': { type: 'boolean' },
  'max-js': { type: 'string' },
  exposures: { type: 'string', default: 'default' },
  timeout: { type: 'string' },
  dns: { type: 'string' },
  offline: { type: 'boolean' },
  pages: { type: 'string' },
  psi: { type: 'boolean' },
  browser: { type: 'boolean' },
  chrome: { type: 'string' },
  'psi-key': { type: 'string' },
  insecure: { type: 'boolean' },
  quiet: { type: 'boolean', short: 'q' },
  'no-color': { type: 'boolean' },
  version: { type: 'boolean', short: 'v' },
  help: { type: 'boolean', short: 'h' },
};

function displayPath(p) {
  const abs = resolve(p);
  const rel = relative(process.cwd(), abs);
  return rel && !rel.startsWith('..') && !isAbsolute(rel) ? `./${rel}` : abs;
}

export async function main(argv, io = {}) {
  const stdout = io.stdout || process.stdout;
  const stderr = io.stderr || process.stderr;
  const env = io.env || process.env;
  const fail = (msg) => {
    stderr.write(`\n  ✘ ${msg}\n\n`);
    return 2;
  };

  let args;
  try {
    args = parseArgs({ args: argv, allowPositionals: true, options: OPTIONS });
  } catch (e) {
    return fail(`${e.message}\n    Run golive-check --help to see the options.`);
  }
  const o = args.values;
  if (o.help) {
    stdout.write(HELP);
    return 0;
  }
  if (o.version) {
    stdout.write(`${VERSION}\n`);
    return 0;
  }
  if (args.positionals.length === 0) {
    stdout.write(HELP);
    return 2;
  }
  if (args.positionals.length > 1) return fail('Give one website at a time.');

  const failOn = String(o['fail-on']).toLowerCase();
  if (![...LEVELS, 'none'].includes(failOn)) return fail(`--fail-on must be one of: ${[...LEVELS, 'none'].join(', ')}`);
  let rules = null;
  if (o.rules) {
    let text;
    try {
      text = readFileSync(o.rules, 'utf8');
    } catch (e) {
      return fail(`Could not read the rules file: ${e.message}`);
    }
    const parsed = parseRules(text);
    if (parsed.errors.length) return fail(`The rules file ${o.rules} has ${parsed.errors.length === 1 ? 'a mistake' : 'mistakes'}:\n    ${parsed.errors.slice(0, 10).join('\n    ')}`);
    rules = parsed.rules;
  }
  const only = o.only ? o.only.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean) : null;
  const unknown = only?.filter((g) => !GROUP_IDS.includes(g)) || [];
  if (unknown.length) return fail(`Unknown group: ${unknown.join(', ')}. Choose from: ${GROUP_IDS.join(', ')}`);
  const maxJs = o['max-js'] === undefined ? 40 : Number(o['max-js']);
  if (!Number.isInteger(maxJs) || maxJs < 0 || maxJs > 500) return fail('--max-js must be a whole number from 0 to 500');
  const pages = o.pages === undefined ? 25 : Number(o.pages);
  if (!Number.isInteger(pages) || pages < 0 || pages > 200) return fail('--pages must be a whole number from 0 to 200');
  if (!['default', 'full', 'off'].includes(o.exposures)) return fail('--exposures must be default, full or off');
  const timeout = o.timeout === undefined ? 15 : Number(o.timeout);
  if (!(timeout >= 1 && timeout <= 120)) return fail('--timeout must be between 1 and 120 seconds');
  const dnsServers = o.dns === undefined ? undefined : String(o.dns).trim();
  if (dnsServers && dnsServers !== 'system') {
    try {
      new Resolver().setServers(dnsServers.split(',').map((x) => x.trim()));
    } catch {
      return fail('--dns must be "system" or IP addresses separated by commas, for example 1.1.1.1,8.8.8.8');
    }
  }
  if (o.insecure) env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

  const brand = { name: o['brand-name'] || null, color: o['brand-color'] || null, url: o['brand-url'] || null, logo: null };
  if (brand.color && !/^#([0-9a-f]{3}|[0-9a-f]{6})$/i.test(brand.color)) return fail('--brand-color must be a hex colour like #0a66c2');
  if (brand.url && !/^https?:\/\//i.test(brand.url)) return fail('--brand-url must start with https://');
  if (o['brand-logo']) {
    const types = { '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.webp': 'image/webp', '.gif': 'image/gif', '.svg': 'image/svg+xml' };
    const type = types[extname(o['brand-logo']).toLowerCase()];
    if (!type) return fail('--brand-logo must be a PNG, JPG, WebP, GIF or SVG file');
    let buf;
    try {
      buf = readFileSync(o['brand-logo']);
    } catch (e) {
      return fail(`Could not read the logo: ${e.message}`);
    }
    if (buf.length > 400_000) return fail('--brand-logo must be 400 KB or smaller');
    brand.logo = `data:${type};base64,${buf.toString('base64')}`;
  }
  const htmlOpts = { preparedBy: o['prepared-by'] || null, preparedFor: o['prepared-for'] || null, brand, credit: !o['no-credit'] };
  if (o.pdf && (!browserSupported() || !findChrome(o.chrome))) {
    return fail('--pdf needs Chrome, Edge or Chromium (and Node.js 22 or newer). Install Chrome, or give its path with --chrome');
  }
  const jsonOut = o.json === '-';
  const color = !o['no-color'] && !env.NO_COLOR && !!stdout.isTTY && !jsonOut;
  const k = palette(!!stderr.isTTY && !env.NO_COLOR && !o['no-color']);
  const live = !!stderr.isTTY && !jsonOut;
  const clear = () => live && stderr.write('\r\x1b[2K');
  const onGroup = live ? (g) => stderr.write(`\r\x1b[2K  ${k.dim(`Checking ${g.name}…`)}`) : null;

  let report;
  try {
    report = await scan(args.positionals[0], {
      deep: !!o.deep || !!only?.includes('backend'),
      only,
      maxJs,
      timeout,
      dnsServers,
      pages,
      psi: !!o.psi || !!o['psi-key'],
      psiKey: o['psi-key'] || null,
      browser: !!o.browser,
      offline: !!o.offline,
      chrome: o.chrome || null,
      exposures: o.exposures,
      onGroup,
    });
  } catch (e) {
    clear();
    if (e instanceof ScanError) return fail(e.message);
    throw e;
  }
  clear();
  if (rules) applyRules(report, rules, summarize);

  if (o.compare) {
    let base = null;
    if (/\.json$/i.test(o.compare) || existsSync(o.compare)) {
      try {
        base = JSON.parse(readFileSync(o.compare, 'utf8'));
        if (!Array.isArray(base.results)) throw new Error('it is not a GoLive Check JSON report');
      } catch (e) {
        return fail(`Could not read ${o.compare}: ${e.message}`);
      }
    } else {
      if (live) stderr.write(`\r\x1b[2K  ${k.dim(`Checking ${o.compare} to compare…`)}`);
      try {
        base = await scan(o.compare, { deep: false, only, maxJs, timeout, dnsServers, pages, offline: !!o.offline, exposures: o.exposures });
      } catch (e) {
        clear();
        if (e instanceof ScanError) return fail(`Could not check ${o.compare}: ${e.message}`);
        throw e;
      }
      clear();
    }
    if (rules) applyRules(base, rules, summarize);
    report.comparison = compareReports(base, report);
  }

  let htmlPath = null;
  try {
    if (!o['no-html']) {
      htmlPath = o.html || `golive-report-${report.host.replace(/[^a-z0-9.-]/gi, '_')}.html`;
      writeFileSync(htmlPath, renderHtml(report, htmlOpts));
    }
    if (o.json && !jsonOut) writeFileSync(o.json, `${JSON.stringify(report, null, 2)}\n`);
    if (o.md) writeFileSync(o.md, `${renderMarkdown(report)}\n`);
  } catch (e) {
    return fail(`Could not save the report: ${e.message}`);
  }
  if (o.pdf) {
    if (live) stderr.write(`\r\x1b[2K  ${k.dim('Saving the PDF…')}`);
    let source = htmlPath;
    if (!source) {
      source = join(tmpdir(), `golive-report-${process.pid}.html`);
      writeFileSync(source, renderHtml(report, htmlOpts));
    }
    try {
      await htmlToPdf(findChrome(o.chrome), resolve(source), resolve(o.pdf));
    } catch (e) {
      clear();
      return fail(`Could not save the PDF: ${e.message}`);
    }
    clear();
  }

  if (jsonOut) stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  else {
    stdout.write(
      renderTerminal(report, {
        color,
        quiet: !!o.quiet,
        columns: stdout.columns || 100,
        htmlPath: htmlPath ? displayPath(htmlPath) : null,
        pdfPath: o.pdf ? displayPath(o.pdf) : null,
      }),
    );
  }

  return shouldFail(report, failOn) ? 1 : 0;
}
