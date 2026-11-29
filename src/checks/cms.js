// WordPress, Joomla, Drupal and Magento: the problems each one is famous for.
import { pool, plural } from '../util.js';

export const group = { id: 'cms', name: 'CMS & plugins' };

const HOSTED = new Set(['Wix', 'Squarespace', 'Webflow', 'Shopify', 'Ghost', 'BigCommerce']);

/** -1, 0 or 1, comparing dotted version numbers. */
export function compareVersions(a, b) {
  const pa = String(a).split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  const pb = String(b).split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
}

async function wordpress(ctx, add) {
  const { client, origin, doc } = ctx;
  const api = (ctx.opts.wpApi || 'https://api.wordpress.org').replace(/\/$/, '');
  const get = (path, opts = {}) => client.request(origin + path, { maxBytes: 200000, ...opts });

  // 1. Core version
  let version = ((doc.tags.find((t) => t.name === 'meta' && /generator/i.test(t.attrs.name || ''))?.attrs.content || '').match(/WordPress (\d+\.\d+(?:\.\d+)?)/) || [])[1];
  if (!version) {
    const feed = await get('/feed/');
    version = (feed.text.match(/wordpress\.org\/\?v=(\d+\.\d+(?:\.\d+)?)/) || [])[1];
  }
  if (!version) version = (doc.html.match(/\/wp-includes\/[^"']+\?ver=(\d+\.\d+(?:\.\d+)?)/) || [])[1];
  const offline = !!ctx.opts.offline;
  const latestRes = offline ? { text: '' } : await client.request(`${api}/core/version-check/1.7/`, { maxBytes: 200000, timeout: 10000 });
  let latest = null;
  try {
    latest = JSON.parse(latestRes.text).offers?.[0]?.current || null;
  } catch {
    /* offline */
  }
  if (!version) {
    add({ id: 'cms.wp-core', title: 'WordPress version', level: 'medium', status: 'pass', summary: 'The WordPress version is hidden (good). Keep it updated anyway' });
  } else if (!latest) {
    add({ id: 'cms.wp-core', title: 'WordPress version', status: 'info', summary: `WordPress ${version} (could not reach wordpress.org to compare)` });
  } else {
    const behind = compareVersions(version, latest) < 0;
    const majorBehind = parseInt(version, 10) < parseInt(latest, 10);
    add({
      id: 'cms.wp-core',
      title: 'WordPress version',
      level: majorBehind ? 'high' : 'medium',
      status: behind ? 'fail' : 'pass',
      summary: behind ? `WordPress ${version} is out of date (latest is ${latest})` : `WordPress ${version} is the latest version`,
      why: 'Most hacked WordPress sites run old versions with publicly known bugs.',
      fix: 'Update WordPress in Dashboard → Updates (take a backup first), and turn on automatic minor updates.',
    });
  }

  // 2. Plugins and theme
  const slugs = [...new Set([...doc.html.matchAll(/\/wp-content\/plugins\/([a-z0-9_-]+)\//gi)].map((m) => m[1].toLowerCase()))].slice(0, 12);
  const theme = (doc.html.match(/\/wp-content\/themes\/([a-z0-9_-]+)\//i) || [])[1]?.toLowerCase();
  const verFromAssets = (slug) => (doc.html.match(new RegExp(`/wp-content/plugins/${slug}/[^"']+\\?ver=(\\d+(?:\\.\\d+){1,3})`, 'i')) || [])[1];
  const items = [...slugs.map((s) => ({ kind: 'plugin', slug: s })), ...(theme ? [{ kind: 'theme', slug: theme }] : [])];
  const checked = await pool(items, 4, async (it) => {
    let installed = null;
    if (it.kind === 'plugin') {
      const rd = await get(`/wp-content/plugins/${it.slug}/readme.txt`, { maxBytes: 20000 });
      installed = rd.status === 200 ? (rd.text.match(/^\s*Stable tag:\s*([\d.]+)/im) || [])[1] : null;
      installed = installed || verFromAssets(it.slug);
    } else {
      const css = await get(`/wp-content/themes/${it.slug}/style.css`, { maxBytes: 20000 });
      installed = css.status === 200 ? (css.text.match(/^\s*Version:\s*([\d.]+)/im) || [])[1] : null;
    }
    const info = offline
      ? { text: '' }
      : await client.request(`${api}/${it.kind}s/info/1.2/?action=${it.kind}_information&request[slug]=${encodeURIComponent(it.slug)}`, {
          maxBytes: 300000,
          timeout: 10000,
        });
    let newest = null;
    try {
      newest = JSON.parse(info.text).version || null;
    } catch {
      /* premium or unknown */
    }
    return { ...it, installed, newest };
  });
  const old = checked.filter((c) => c.installed && c.newest && compareVersions(c.installed, c.newest) < 0);
  if (items.length) {
    add({
      id: 'cms.wp-plugins',
      title: 'Plugins and theme up to date',
      level: 'medium',
      status: old.length ? 'fail' : 'pass',
      summary: old.length
        ? `${plural(old.length, 'plugin or theme', 'plugins or themes')} out of date (of ${items.length} found on the home page)`
        : `${plural(items.length, 'plugin or theme', 'plugins and themes')} found, none known to be out of date`,
      evidence: [
        ...old.map((c) => `${c.slug} ${c.installed} → ${c.newest}`),
        ...checked.filter((c) => !c.installed || !c.newest).slice(0, 4).map((c) => `${c.slug}: version ${c.installed ? 'found' : 'hidden'}${c.newest ? '' : ', not on wordpress.org (premium?)'}`),
      ].slice(0, 10),
      why: 'Old plugins are the number one way WordPress sites get hacked.',
      fix: 'Update them in Dashboard → Plugins, remove plugins you do not use, and turn on auto-updates for trusted ones.',
    });
  }

  // 3. Usernames
  const users = await get('/wp-json/wp/v2/users', { maxBytes: 100000, headers: { accept: 'application/json' } });
  let names = [];
  try {
    const j = JSON.parse(users.text);
    if (users.status === 200 && Array.isArray(j)) names = j.map((u) => u.slug).filter(Boolean);
  } catch {
    /* blocked */
  }
  if (!names.length) {
    const a = await client.request(`${origin}/?author=1`, { maxBytes: 5000 });
    const m = (a.location || '').match(/\/author\/([^/]+)/);
    if (m) names = [decodeURIComponent(m[1])];
  }
  add({
    id: 'cms.wp-users',
    title: 'WordPress usernames hidden',
    level: 'medium',
    status: names.length ? 'fail' : 'pass',
    summary: names.length ? `Anyone can see the login names: ${names.slice(0, 4).join(', ')}${names.length > 4 ? '…' : ''}` : 'Login names are not listed publicly',
    why: 'With the username known, an attacker only has to guess the password.',
    fix: 'Block /wp-json/wp/v2/users and ?author= for visitors (most security plugins have a switch), and use 2FA for admins.',
  });

  // 4. XML-RPC
  const x = await get('/xmlrpc.php', { maxBytes: 5000 });
  const xmlrpc = (x.status === 200 || x.status === 405) && /XML-RPC server accepts POST requests only/i.test(x.text);
  add({
    id: 'cms.wp-xmlrpc',
    title: 'XML-RPC turned off',
    level: 'medium',
    status: xmlrpc ? 'fail' : 'pass',
    summary: xmlrpc ? '/xmlrpc.php is on' : '/xmlrpc.php is blocked',
    why: 'xmlrpc.php lets attackers try hundreds of passwords in one request, and is used in DDoS attacks.',
    fix: 'Turn it off with a security plugin, or block /xmlrpc.php in your server settings (unless the Jetpack or WordPress app needs it).',
  });

  // 5. Setup pages left open
  const [inst, setup] = await Promise.all([get('/wp-admin/install.php'), get('/wp-admin/setup-config.php')]);
  const openSetup = (inst.status === 200 && /<form[^>]+id=["']setup["']|wp_install|five-minute WordPress installation/i.test(inst.text) && !/Already Installed/i.test(inst.text)) ||
    (setup.status === 200 && /setup-config\.php\?step=1|database connection details/i.test(setup.text));
  add({
    id: 'cms.wp-install',
    title: 'WordPress setup page closed',
    level: 'critical',
    status: openSetup ? 'fail' : 'pass',
    summary: openSetup ? 'The WordPress setup page is open: anyone can finish the install and take over the site' : 'WordPress is installed, the setup page is closed',
    fix: 'Finish the installation now, or remove the files until you are ready.',
  });
}

async function others(ctx, add, name) {
  const { client, origin } = ctx;
  const get = (p) => client.request(origin + p, { maxBytes: 50000 });
  if (name === 'Joomla') {
    const r = await get('/administrator/manifests/files/joomla.xml');
    const v = r.status === 200 ? (r.text.match(/<version>([\d.]+)<\/version>/) || [])[1] : null;
    add({
      id: 'cms.joomla-version',
      title: 'Joomla version hidden',
      level: 'low',
      status: v ? 'fail' : 'pass',
      summary: v ? `Anyone can read the Joomla version: ${v}` : 'The Joomla version is not shown',
      fix: 'Keep Joomla updated (System → Update) and block /administrator/manifests/ for visitors.',
    });
  } else if (name === 'Drupal') {
    const rs = await Promise.all([get('/CHANGELOG.txt'), get('/core/CHANGELOG.txt')]);
    const hit = rs.find((r) => r.status === 200 && /^Drupal \d/m.test(r.text));
    const v = hit ? (hit.text.match(/^Drupal (\d+\.\d+(?:\.\d+)?)/m) || [])[1] : null;
    add({
      id: 'cms.drupal-version',
      title: 'Drupal version hidden',
      level: 'low',
      status: v ? 'fail' : 'pass',
      summary: v ? `CHANGELOG.txt shows Drupal ${v}${/^7\./.test(v) ? ' (Drupal 7 is end of life since January 2025)' : ''}` : 'CHANGELOG.txt is not public',
      fix: 'Delete or block CHANGELOG.txt and keep Drupal core updated.',
    });
  } else if (name === 'Magento') {
    const m1 = /\/skin\/frontend\/|Mage\.Cookies/.test(ctx.doc.html);
    const v = await get('/magento_version');
    add({
      id: 'cms.magento',
      title: 'Magento version',
      level: m1 ? 'high' : 'low',
      status: m1 || (v.status === 200 && /^Magento\//.test(v.text)) ? 'fail' : 'pass',
      summary: m1 ? 'This looks like Magento 1, which gets no security fixes since June 2020' : v.status === 200 && /^Magento\//.test(v.text) ? `/magento_version shows ${v.text.trim().slice(0, 40)}` : 'The Magento version is not shown',
      fix: m1 ? 'Move to Magento 2 (Adobe Commerce) or another platform.' : 'Block /magento_version and keep Magento patched.',
    });
  }
}

export async function run(ctx, add) {
  const s = ctx.site;
  const name = s.cms || (s.shop === 'Magento' ? 'Magento' : s.shop);
  if (!name) {
    add({ id: 'cms.none', title: 'CMS checks', status: 'skip', summary: 'Not needed: no WordPress, Joomla, Drupal or Magento found' });
    return;
  }
  if (name === 'WordPress') return wordpress(ctx, add);
  if (HOSTED.has(name)) {
    add({
      id: 'cms.hosted',
      title: `${name} platform`,
      status: 'info',
      summary: `${name} keeps its own servers updated. Check the apps or plugins you added, and turn on 2FA for every admin account.`,
    });
    return;
  }
  return others(ctx, add, name);
}
