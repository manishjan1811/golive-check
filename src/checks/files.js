// Leaked files, folder listings and full server paths.
//
// The "Index of" title and the IIS "[To Parent Directory]" folder-listing patterns are
// adapted from OWASP ZAP's DirectoryBrowsingScanRule (github.com/zaproxy/zap-extensions),
// Copyright The ZAP Development Team, Apache License 2.0. See THIRD_PARTY_NOTICES.md.
import { decode } from '../html.js';
import { NOTES, pool, plural, resolveUrl, shortPath } from '../util.js';
import { collect } from './code.js';

export const group = { id: 'files', name: 'Leaked files' };

const notHtml = (r) => !/^\s*</.test(r.text.slice(0, 100));
const startsWith = (bytes) => (r) => r.buf.length >= bytes.length && r.buf.subarray(0, bytes.length).equals(Buffer.from(bytes));

const ENV = (r) => notHtml(r) && /^\s*[A-Z][A-Z0-9_]*\s*=/m.test(r.text);
const ARCHIVE = (r) => !/html/i.test(r.headers['content-type'] || '') && (startsWith([0x50, 0x4b, 0x03, 0x04])(r) || startsWith([0x1f, 0x8b])(r));
const SQL = (r) => notHtml(r) && /CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump/i.test(r.text);
const WP_CONFIG = (r) => /DB_PASSWORD|DB_NAME|define\(\s*['"]AUTH_KEY/.test(r.text);
const SFTP = (r) => notHtml(r) && /"(?:password|host|remotePath)"\s*:/.test(r.text);

const ENV_WHY = 'Anyone can download it. It usually holds database passwords and API keys.';
const ENV_FIX = 'Delete it from the server (it must never be inside the public folder), then change every password and key that was in it.';
const ARCHIVE_WHY = 'A backup of the site can contain the full source code, passwords and the database.';
const ARCHIVE_FIX = 'Delete it from the public folder. Keep backups outside the website root, or in private storage.';

// [path, name, level, test, why, fix]
export const PROBES = [
  ['/.env', '.env file', 'critical', ENV, ENV_WHY, ENV_FIX],
  ['/.env.local', '.env.local file', 'critical', ENV, ENV_WHY, ENV_FIX],
  ['/.env.production', '.env.production file', 'critical', ENV, ENV_WHY, ENV_FIX],
  ['/.env.development', '.env.development file', 'critical', ENV, ENV_WHY, ENV_FIX],
  ['/.git/HEAD', 'Git folder (.git)', 'critical', (r) => /^ref: refs\/|^[0-9a-f]{40}\s*$/m.test(r.text) && notHtml(r),
    'Anyone can rebuild your whole source code, and its history, from the .git folder. Old passwords in history leak too.',
    'Block /.git in your server settings or deploy only the build output, then rotate any secret that was ever committed.'],
  ['/.git/config', 'Git config (.git/config)', 'critical', (r) => /\[core\]/.test(r.text) && notHtml(r),
    'The .git folder is public. It can hold the repository address and sometimes a password or token.',
    'Block /.git in your server settings or deploy only the build output.'],
  ['/.svn/entries', 'Subversion folder (.svn)', 'critical', (r) => notHtml(r) && (/^\d+\s*$/.test(r.text) || /^\d+\s*\n\s*dir\b/.test(r.text)),
    'Anyone can download your source code (and its history) from the .svn folder.', 'Block /.svn in your server settings or deploy only the build output.'],
  ['/.svn/wc.db', 'Subversion database (.svn/wc.db)', 'critical', startsWith([0x53, 0x51, 0x4c, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6f, 0x72, 0x6d, 0x61, 0x74, 0x20, 0x33]),
    'The .svn folder is public: its database lists every file of your source code.', 'Block /.svn in your server settings or deploy only the build output.'],
  ['/.hg/requires', 'Mercurial folder (.hg)', 'critical', (r) => notHtml(r) && /\b(revlogv1|fncache|dotencode|store|generaldelta)\b/.test(r.text),
    'Anyone can download your source code (and its history) from the .hg folder.', 'Block /.hg in your server settings or deploy only the build output.'],
  ['/.bzr/README', 'Bazaar folder (.bzr)', 'critical', (r) => /Bazaar control directory/i.test(r.text),
    'Anyone can download your source code from the .bzr folder.', 'Block /.bzr in your server settings or deploy only the build output.'],
  ['/CVS/Root', 'CVS folder', 'high', (r) => notHtml(r) && /^:(pserver|ext|local):/m.test(r.text),
    'It shows the CVS server address and user name, and other CVS files may follow.', 'Block /CVS in your server settings or deploy only the build output.'],
  ['/.htaccess', '.htaccess file', 'medium', (r) => notHtml(r) && /RewriteEngine|RewriteRule|<IfModule|Deny from|Require (all|ip)|AuthUserFile|Options\s+[-+]/.test(r.text),
    'It shows your server rules, hidden paths and sometimes where password files are kept.', 'Block files that start with .ht (Apache does this by default: check that the rule is still there).'],
  ['/Dockerfile', 'Dockerfile', 'low', (r) => notHtml(r) && /^FROM\s+\S+/m.test(r.text),
    'It shows how your app is built, its base image and sometimes build secrets.', 'Deploy only the build output, not the project folder.'],
  ['/nginx.conf', 'nginx config file', 'medium', (r) => notHtml(r) && /\bserver\s*\{|\blocation\s+[/~=]/.test(r.text),
    'It shows your server setup, internal addresses and hidden paths.', 'Remove it from the public folder.'],
  ['/.aws/credentials', 'AWS credentials file', 'critical', (r) => /aws_access_key_id/i.test(r.text) && notHtml(r),
    'This file holds AWS keys that can control your cloud account.', 'Delete it from the server and rotate the AWS keys in IAM now.'],
  ['/.vscode/sftp.json', 'Editor SFTP settings', 'critical', SFTP, 'Editor upload settings often hold the server address, user name and password.', 'Delete the file from the server and change the server password.'],
  ['/sftp-config.json', 'Editor SFTP settings', 'critical', SFTP, 'Editor upload settings often hold the server address, user name and password.', 'Delete the file from the server and change the server password.'],
  ['/wp-config.php.bak', 'WordPress config backup', 'critical', WP_CONFIG, 'A copy of wp-config.php shows the database password as plain text.', 'Delete the backup file and change the database password.'],
  ['/wp-config.php~', 'WordPress config backup', 'critical', WP_CONFIG, 'A copy of wp-config.php shows the database password as plain text.', 'Delete the backup file and change the database password.'],
  ['/backup.zip', 'Site backup (backup.zip)', 'critical', ARCHIVE, ARCHIVE_WHY, ARCHIVE_FIX],
  ['/backup.tar.gz', 'Site backup (backup.tar.gz)', 'critical', ARCHIVE, ARCHIVE_WHY, ARCHIVE_FIX],
  ['/site.zip', 'Site backup (site.zip)', 'critical', ARCHIVE, ARCHIVE_WHY, ARCHIVE_FIX],
  ['/www.zip', 'Site backup (www.zip)', 'critical', ARCHIVE, ARCHIVE_WHY, ARCHIVE_FIX],
  ['/backup.sql', 'Database dump (backup.sql)', 'critical', SQL, 'A database dump holds every user, order and password hash.', 'Delete it from the server now. Keep dumps in private storage.'],
  ['/dump.sql', 'Database dump (dump.sql)', 'critical', SQL, 'A database dump holds every user, order and password hash.', 'Delete it from the server now. Keep dumps in private storage.'],
  ['/database.sql', 'Database dump (database.sql)', 'critical', SQL, 'A database dump holds every user, order and password hash.', 'Delete it from the server now. Keep dumps in private storage.'],
  ['/.env.bak', '.env backup', 'critical', ENV, ENV_WHY, ENV_FIX],
  ['/.env.save', '.env backup', 'critical', ENV, ENV_WHY, ENV_FIX],
  ['/configuration.php.bak', 'Joomla config backup', 'critical', (r) => /\$password|\$secret|class JConfig/.test(r.text), 'A copy of configuration.php shows the database password as plain text.', 'Delete the backup file and change the database password.'],
  ['/configuration.php~', 'Joomla config backup', 'critical', (r) => /\$password|\$secret|class JConfig/.test(r.text), 'A copy of configuration.php shows the database password as plain text.', 'Delete the backup file and change the database password.'],
  ['/app/etc/env.php', 'Magento env.php', 'critical', (r) => /'crypt'|'db'\s*=>/.test(r.text), 'It holds the Magento database password and the encryption key.', 'Point the web root to /pub and block /app for visitors, then change the database password and key.'],
  ['/web.config.bak', 'web.config backup', 'high', (r) => /<configuration>/i.test(r.text) && /connectionString|appSettings/i.test(r.text), 'It can show database connection strings and app secrets.', 'Delete the backup file and change any password that was in it.'],
  ['/.npmrc', '.npmrc file', 'high', (r) => notHtml(r) && /_authToken|_auth\s*=|registry\s*=/.test(r.text), 'It can hold an npm token that lets someone publish packages as you.', 'Delete it from the server and revoke any npm token that was in it.'],
  ['/.htpasswd', '.htpasswd file', 'high', (r) => notHtml(r) && /^[^:\s<]+:(\$apr1\$|\$2[aby]\$|\{SHA\})/m.test(r.text), 'It holds user names and password hashes that can be cracked offline.', 'Move it outside the website folder and change those passwords.'],
  ['/storage/logs/laravel.log', 'Laravel log', 'high', (r) => /\]\s*\w+\.(ERROR|INFO|DEBUG|WARNING|CRITICAL)/.test(r.text) && notHtml(r), 'Logs show errors, file paths, emails and sometimes tokens.', 'Point the web root to /public (not the project folder) and delete public logs.'],
  ['/phpinfo.php', 'phpinfo page', 'medium', (r) => /phpinfo\(\)|PHP Version \d/.test(r.text), 'It shows server paths, settings and versions that help attackers.', 'Delete phpinfo.php (and info.php) from the server.'],
  ['/info.php', 'phpinfo page', 'medium', (r) => /phpinfo\(\)|PHP Version \d/.test(r.text), 'It shows server paths, settings and versions that help attackers.', 'Delete info.php from the server.'],
  ['/server-status', 'Apache server-status', 'medium', (r) => /Apache Server Status/i.test(r.text), 'It shows live requests to your server, including private page addresses.', 'Allow /server-status only from localhost in your Apache settings.'],
  ['/wp-content/debug.log', 'WordPress debug log', 'medium', (r) => /PHP (Notice|Warning|Fatal error|Deprecated)/.test(r.text) && notHtml(r), 'It shows file paths and errors that help attackers.', 'Set WP_DEBUG_LOG to false (or to a private path) and delete the file.'],
  ['/docker-compose.yml', 'docker-compose.yml', 'medium', (r) => notHtml(r) && /^services\s*:/m.test(r.text), 'It shows how your app is built and can contain passwords.', 'Deploy only the build output, not the project folder.'],
  ['/.DS_Store', '.DS_Store file', 'low', startsWith([0x00, 0x00, 0x00, 0x01, 0x42, 0x75, 0x64, 0x31]), 'A Mac folder file that lists the names of other files in that folder.', 'Delete .DS_Store files before you upload, and add them to .gitignore.'],
  ['/.idea/workspace.xml', 'IDE project file', 'low', (r) => /<project version=/.test(r.text), 'It lists your file names and editor settings.', 'Deploy only the build output, not the project folder.'],
];

// Pages that list every file in a folder.
export const LISTING_SIGNS = [
  /<title>\s*Index of \/[^<]*<\/title>/i, // Apache, nginx, lighttpd, Fastify and many more (ZAP)
  /<h1>\s*Index of \/[^<]*<\/h1>/i,
  /<pre><A\s+HREF\s*=\s*"\/[^>]*">\[To Parent Directory\]<\/A><br><br>/i, // IIS sub-folder (ZAP)
  /&lt;dir&gt;\s*<A\s+HREF\s*=\s*"[^"]+">/i, // IIS
  /<title>\s*Directory listing for \/[^<]*<\/title>|<h1>\s*Directory listing for \/[^<]*<\/h1>/i, // Python http.server, Tomcat
  /<title>\s*listing directory \/[^<]*<\/title>/i, // Node serve-index
  /<title>\s*Directory: \/[^<]*<\/title>/i, // Jetty
];
// A cloud storage bucket (Amazon S3, Google Cloud Storage) that lists its files.
const BUCKET_LISTING = /<ListBucketResult[\s>][\s\S]*?<(?:Key|Prefix)>/;

/** A folder listing. HTML signs only count in HTML answers (a JavaScript file may contain them as text). */
export function isListing(text, type = '') {
  const t = String(text || '');
  if (/xml/i.test(type) || /^\s*<\?xml/.test(t)) return BUCKET_LISTING.test(t);
  if (type && !/html/i.test(type)) return false;
  if (!type && !/^\s*</.test(t)) return false;
  return LISTING_SIGNS.some((re) => re.test(t));
}

/** The folder a listing says it shows ("Index of /vendor/" → /vendor/), or null. */
export function listingFolder(text) {
  const m = String(text).match(/<title>\s*(?:Index of|Directory listing for|listing directory|Directory:)\s+(\/[^<]*?)\s*<\/title>/i);
  if (!m) return null;
  let p = decode(m[1]);
  try {
    p = decodeURI(p);
  } catch {
    /* keep as is */
  }
  return p.endsWith('/') ? p : `${p}/`;
}

/**
 * False-alarm guard: the folder in the title must be the one we asked for (or its end,
 * when a proxy adds a prefix: /static/vendor/ may show "Index of /vendor/").
 */
export function listingMatches(text, path) {
  const shown = listingFolder(text);
  if (!shown) return true;
  let asked = path.endsWith('/') ? path : `${path}/`;
  try {
    asked = decodeURI(asked);
  } catch {
    /* keep as is */
  }
  return asked.toLowerCase().endsWith(shown.toLowerCase());
}

/** File and folder names shown on a folder-listing page (or in a bucket listing). */
export function listingEntries(text) {
  const names = [];
  for (const m of text.matchAll(/<Key>([^<]{1,200})<\/Key>/g)) if (!names.includes(m[1])) names.push(decode(m[1]));
  for (const m of text.matchAll(/<a\s[^>]*href\s*=\s*["']([^"'#]+)["'][^>]*>([^<]{1,100})<\/a>/gi)) {
    const label = decode(m[2]).trim();
    if (!label || m[1].startsWith('?') || /parent directory|^\.\.\/?$|^(name|last modified|size|description)$/i.test(label)) continue;
    if (!names.includes(label)) names.push(label);
  }
  return names;
}

const API_DIR = /^\/(?:api|graphql|rest|wp-json|v\d+)(?:\/|$)/i;

/**
 * Folders worth checking for a file list: the folders (and parent folders) of the files
 * the home page loads, shallow ones first, then a few common folder names.
 */
export function folderCandidates(ctx, fileUrls = [], max = 15) {
  const refs = [...fileUrls];
  for (const s of ctx.doc.scripts) if (s.attrs.src) refs.push(s.attrs.src);
  for (const t of ctx.doc.tags) {
    const a = t.attrs;
    if (['img', 'source', 'video', 'audio', 'embed'].includes(t.name) && a.src) refs.push(a.src);
    if (t.name === 'video' && a.poster) refs.push(a.poster);
    if (t.name === 'link' && a.href && /stylesheet|icon|preload|modulepreload|manifest|prefetch/i.test(a.rel || '')) refs.push(a.href);
  }
  const found = [];
  for (const ref of refs) {
    const u = resolveUrl(ref, ctx.page.url);
    if (!u) continue;
    const x = new URL(u);
    if (x.origin !== ctx.origin) continue;
    let dir = x.pathname.slice(0, x.pathname.lastIndexOf('/') + 1);
    while (dir.length > 1) {
      if (!API_DIR.test(dir) && !/%|\.\./.test(dir) && !found.includes(dir)) found.push(dir);
      dir = dir.slice(0, dir.lastIndexOf('/', dir.length - 2) + 1);
    }
  }
  const depth = (d) => d.split('/').length;
  found.sort((a, b) => depth(a) - depth(b));
  const wp = ctx.site?.cms === 'WordPress' ? ['/wp-content/uploads/', '/wp-content/plugins/'] : [];
  const shallow = found.filter((d) => depth(d) <= 3);
  const deep = found.filter((d) => depth(d) > 3);
  const guesses = ['/uploads/', '/images/', '/files/', '/backup/', '/vendor/', '/static/', '/assets/'];
  return [...new Set([...wp, ...shallow, ...guesses, ...deep])].slice(0, max);
}

// ---------- Full server paths ----------
// Absolute paths on the server's disk, such as /var/www/html/index.php,
// /usr/src/app/dist/app.js or C:\inetpub\wwwroot\login.aspx
const UNIX_PATH = /(?<![\w.:/%~-])\/(?:var|usr|srv|opt|etc|root|home|Users|Library|mnt|data|app|www|tmp|private)\/[\w.@+~-]+(?:\/[\w.@+~-]+)*/g;
const WIN_SEGMENT = String.raw`(?:Program Files(?: \(x86\))?|Documents and Settings|[\w.$~@+()-]+)`;
const WIN_PATH = new RegExp(String.raw`(?<![A-Za-z0-9])[A-Za-z]:(?:\\{1,2}${WIN_SEGMENT}){2,}`, 'g');
// Words that show a path sits in an error message, not in normal page text.
const ERROR_NEAR = /\b(?:Fatal error|Parse error|Warning|Notice|Deprecated|Exception|Traceback|Stack ?trace|Call Stack|ENOENT|EACCES|EPERM|No such file or directory|failed to open stream|Permission denied|on line|line \d+|DOCUMENT_ROOT|SCRIPT_FILENAME|Physical Path|include_path|open_basedir)\b|\bat [\w.$<>[\] ]{1,80} \(/i;

/**
 * Full server paths in a response. In HTML, a path counts only when an error message is
 * next to it (a tutorial page may mention /var/www on purpose). In other error answers
 * (`strict`), it also counts when it names a file or sits under a key like "location" or
 * "stack". `skip` is the address we asked for: servers often repeat it
 * ("Cannot GET /app/etc/env.php"), which is not a leak.
 */
export function findServerPaths(text, { html = false, strict = false, skip = '' } = {}) {
  let body = String(text || '');
  // In HTML only the visible text counts: href="/app/login" is a link, not a disk path.
  if (html) body = body.replace(/<script\b[\s\S]*?<\/script>|<style\b[\s\S]*?<\/style>/gi, ' ').replace(/<[^>]*>/g, ' ');
  else body = body.split('\n').filter((line) => !/^\s*(#|;|\/\/)/.test(line)).join('\n'); // comments in config files
  body = body.replace(/\b(?:https?|ftp|file):\/\/[^\s"'<>)]*/gi, ' '); // addresses, not disk paths
  const out = [];
  const consider = (p, index) => {
    const path = p.replace(/[.,;:)]+$/, '');
    if (skip.length > 1 && (path.startsWith(skip) || skip.startsWith(path))) return;
    const near = ERROR_NEAR.test(body.slice(Math.max(0, index - 300), index + path.length + 300));
    if (html && !near) return;
    if (strict && !near && !/\.[a-z0-9]{1,6}$/i.test(path) && !/"(?:location|file|filename|path|stack|trace|source|error|message)"\s*:\s*"?[^"]{0,200}$/i.test(body.slice(Math.max(0, index - 200), index))) return;
    if (!out.includes(path)) out.push(path);
  };
  for (const m of body.matchAll(UNIX_PATH)) consider(m[0], m.index);
  for (const m of body.matchAll(WIN_PATH)) consider(m[0].replace(/\\\\/g, '\\'), m.index);
  return out;
}


export async function run(ctx, add) {
  const { client, origin } = ctx;
  const get = (path) => client.request(origin + path, { maxBytes: 16384, cache: false });

  const res = await pool(PROBES, 8, ([path]) => get(path));
  const open = [];
  PROBES.forEach((p, i) => {
    const r = res[i];
    if ((r.status === 200 || r.status === 206) && p[3](r)) open.push([p, r]);
  });
  const seenName = new Set();
  for (const [[path, name, level, , why, fix]] of open) {
    if (seenName.has(name)) continue;
    seenName.add(name);
    const more = open.filter(([p]) => p[1] === name).map(([p]) => p[0]);
    add({
      id: `files.${path.replace(/[^a-z0-9]+/gi, '-').replace(/^-|-$/g, '')}`,
      title: `${name} is public`,
      level,
      status: 'fail',
      summary: `Anyone can download ${more.map((m) => origin + m).join(' and ')}`,
      why,
      fix,
      learn: `${NOTES}/pages/cicd/exposed-secrets.html`,
    });
  }
  if (!open.length) {
    add({
      id: 'files.probes',
      title: 'Private files',
      level: 'critical',
      status: 'pass',
      summary: `None of the ${PROBES.length} risky files we tried (.env, .git, backups, logs…) can be downloaded`,
    });
  }

  // Folder listings: open the likely folders now. Every answer is looked at in finish(),
  // together with the pages the crawler reads, so a listing met anywhere is reported.
  const { files } = await collect(ctx);
  const list = folderCandidates(ctx, files.map((f) => f.url));
  await pool(list, 4, (d) => client.request(origin + d, { maxBytes: 20000 }));
  ctx.found.folders = list.length;
  ctx.found.leaked = open.map(([, r]) => r.url);
}

const sameHost = (ctx, url) => {
  try {
    return new URL(url).hostname === ctx.host;
  } catch {
    return false;
  }
};
const pathOf = (url) => {
  try {
    const p = new URL(url).pathname;
    try {
      return decodeURIComponent(p);
    } catch {
      return p;
    }
  } catch {
    return '';
  }
};

export async function finish(ctx, add) {
  const { origin } = ctx;
  const seen = ctx.seen || { errors: [], listings: [] };

  // Folder listings
  const listed = new Map();
  const bodies = new Set(); // a server that shows one listing for every address is reported once
  for (const l of seen.listings) {
    if (!sameHost(ctx, l.url) || !listingMatches(l.text, new URL(l.url).pathname)) continue;
    const key = new URL(l.url).pathname;
    const bucket = BUCKET_LISTING.test(l.text);
    if (listed.has(key) || bodies.has(l.text) || (bucket && !key.endsWith('/'))) continue;
    bodies.add(l.text);
    const names = listingEntries(l.text);
    listed.set(key, `${l.url.split('?')[0]}${bucket ? ' (storage bucket listing)' : ''}${names.length ? ` (${plural(names.length, 'entry', 'entries')}: ${names.slice(0, 4).join(', ')}${names.length > 4 ? '…' : ''})` : ''}`);
  }
  const folders = ctx.found.folders || 0;
  add({
    id: 'files.listing',
    title: 'Folder listings',
    level: 'medium',
    status: listed.size ? 'fail' : 'pass',
    summary: listed.size
      ? `${plural(listed.size, 'folder shows', 'folders show')} a list of every file inside`
      : `Checked ${plural(folders, 'folder')}${ctx.crawlPromise ? ' and every page read' : ''}: no file lists`,
    evidence: [...listed.values()].slice(0, 6),
    why: 'A file list shows private uploads, backups and old files that were never linked.',
    fix: 'Turn off directory listing: nginx autoindex off;  Apache Options -Indexes  IIS: turn off Directory Browsing  Node (serve-static / fastify-static): do not enable the list option.  Storage buckets: remove public "List" access.',
  });

  // Full server paths: in pages, JSON answers and error answers that any check got.
  // Files that are already reported as leaked (nginx.conf, .env…) are left out: paths inside
  // a config file are expected, not a "disclosure". Note for Broken Crystals: its real case
  // (a file path in a 500 error) needs a malformed x-product-name header, which GoLive Check
  // will not send, so this check passes there.
  const leakedUrls = new Set(ctx.found.leaked || []);
  const leaks = [];
  const done = new Set();
  let checked = 0;
  const look = (url, status, text, opts) => {
    if (!text || done.has(url) || leakedUrls.has(url) || !sameHost(ctx, url)) return;
    done.add(url);
    checked++;
    const paths = findServerPaths(text, { ...opts, skip: pathOf(url) });
    if (paths.length) leaks.push(`${shortPath(url)}${status >= 400 ? ` (error ${status})` : ''}: ${paths.slice(0, 3).join(', ')}`);
  };
  look(ctx.page.url, ctx.page.status, ctx.page.text, { html: true });
  for (const e of [...seen.errors, ...(seen.pages || []), ...(seen.json || [])]) {
    if (/javascript|css|image|font/i.test(e.type)) continue;
    const html = /html/i.test(e.type) || /^\s*</.test(e.text.slice(0, 100));
    look(e.url, e.status, e.text, html ? { html: true } : { strict: true });
  }
  add({
    id: 'files.paths',
    title: 'Full server paths',
    level: 'low',
    status: leaks.length ? 'fail' : 'pass',
    summary: leaks.length
      ? `Full paths on your server's disk are visible in ${plural(leaks.length, 'answer')}`
      : `No full server paths in ${plural(checked, 'page, API or error answer', 'pages, API and error answers')}`,
    evidence: leaks.slice(0, 5),
    why: 'A full path such as /var/www/html/ shows where your code lives, user names and the folder layout. Attackers use it to aim file-reading and upload attacks.',
    fix: 'Show a plain error message in production (PHP: display_errors = Off; ASP.NET: customErrors mode="On"; Node: NODE_ENV=production and no file names in error answers), and remove leaked config and log files.',
    learn: `${NOTES}/pages/cicd/exposed-secrets.html`,
  });
}
