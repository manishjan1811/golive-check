import { parseArgs } from 'node:util';
import { writeFileSync } from 'node:fs';
import { relative, resolve, isAbsolute } from 'node:path';
import { Resolver } from 'node:dns/promises';
import { scan, ScanError, GROUPS } from './scan.js';
import { renderTerminal, palette } from './report/terminal.js';
import { renderHtml } from './report/html.js';
import { renderMarkdown } from './report/markdown.js';
import { VERSION, LEVELS, levelAtLeast } from './util.js';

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
  --md <file>            Save a short Markdown summary
  --fail-on <level>      Exit with code 1 when a problem at this level or worse is found:
                         critical, high (default), medium, low or none
  --only <groups>        Run only some groups, comma separated:
                         ${GROUP_IDS.join(', ')}
  --prepared-by <name>   Your name or company, shown on the HTML report
  --pages <number>       How many pages to read for the All pages and Speed checks
                         (default 25, up to 200; 0 = only the home page)
  --psi                  Also get Google PageSpeed scores (Core Web Vitals). Needs a free
                         API key: --psi-key <key> or the PAGESPEED_API_KEY variable
  --max-js <number>      How many JavaScript files to read (default 40)
  --timeout <seconds>    Time limit for each request (default 15)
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
  'fail-on': { type: 'string', default: 'high' },
  only: { type: 'string' },
  'prepared-by': { type: 'string' },
  'max-js': { type: 'string' },
  timeout: { type: 'string' },
  dns: { type: 'string' },
  pages: { type: 'string' },
  psi: { type: 'boolean' },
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
  const only = o.only ? o.only.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean) : null;
  const unknown = only?.filter((g) => !GROUP_IDS.includes(g)) || [];
  if (unknown.length) return fail(`Unknown group: ${unknown.join(', ')}. Choose from: ${GROUP_IDS.join(', ')}`);
  const maxJs = o['max-js'] === undefined ? 40 : Number(o['max-js']);
  if (!Number.isInteger(maxJs) || maxJs < 0 || maxJs > 500) return fail('--max-js must be a whole number from 0 to 500');
  const pages = o.pages === undefined ? 25 : Number(o.pages);
  if (!Number.isInteger(pages) || pages < 0 || pages > 200) return fail('--pages must be a whole number from 0 to 200');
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
      onGroup,
    });
  } catch (e) {
    clear();
    if (e instanceof ScanError) return fail(e.message);
    throw e;
  }
  clear();

  let htmlPath = null;
  try {
    if (!o['no-html']) {
      htmlPath = o.html || `golive-report-${report.host.replace(/[^a-z0-9.-]/gi, '_')}.html`;
      writeFileSync(htmlPath, renderHtml(report, { preparedBy: o['prepared-by'] || null }));
    }
    if (o.json && !jsonOut) writeFileSync(o.json, `${JSON.stringify(report, null, 2)}\n`);
    if (o.md) writeFileSync(o.md, `${renderMarkdown(report)}\n`);
  } catch (e) {
    return fail(`Could not save the report: ${e.message}`);
  }

  if (jsonOut) stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  else {
    stdout.write(
      renderTerminal(report, {
        color,
        quiet: !!o.quiet,
        columns: stdout.columns || 100,
        htmlPath: htmlPath ? displayPath(htmlPath) : null,
      }),
    );
  }

  return report.results.some((r) => r.status === 'fail' && levelAtLeast(r.level, failOn)) ? 1 : 0;
}
