import { NOTES, pool, plural, sameSite } from '../util.js';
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

const LISTING = /<title>\s*Index of \/|<h1>\s*Index of \/|Directory listing for \//i;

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

  // Folder listings
  const { files } = await collect(ctx);
  const dirs = new Set(['/uploads/', '/images/', ...(ctx.site?.cms === 'WordPress' ? ['/wp-content/uploads/', '/wp-content/plugins/'] : [])]);
  for (const f of files) {
    if (!sameSite(f.url, ctx.host)) continue;
    const p = new URL(f.url).pathname;
    const dir = p.slice(0, p.lastIndexOf('/') + 1);
    if (dir.length > 1) dirs.add(dir);
  }
  const list = [...dirs].slice(0, 8);
  const listed = [];
  const lr = await pool(list, 4, (d) => client.request(origin + d, { maxBytes: 20000 }));
  lr.forEach((r, i) => {
    if (r.status === 200 && LISTING.test(r.text)) listed.push(origin + list[i]);
  });
  add({
    id: 'files.listing',
    title: 'Folder listings',
    level: 'medium',
    status: listed.length ? 'fail' : 'pass',
    summary: listed.length ? 'Some folders show a list of every file inside them' : `Checked ${plural(list.length, 'folder')}: no file lists`,
    evidence: listed,
    why: 'A file list shows private uploads, backups and old files that were never linked.',
    fix: 'Turn off directory listing: nginx autoindex off;  Apache Options -Indexes',
  });
}
