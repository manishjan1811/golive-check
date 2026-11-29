// --deep: read-only checks of the Supabase / Firebase projects the site's own code talks to.
// It only counts rows and files. It never downloads a row, never writes, never calls functions.
import { NOTES, pool, plural } from '../util.js';
import { collect } from './code.js';

export const group = { id: 'backend', name: 'Database rules (deep)' };

const LEARN = `${NOTES}/pages/cloud/supabase-firebase.html`;
const SENSITIVE = /user|profile|customer|client|order|payment|message|chat|lead|contact|subscri|invoice|account|address|booking|appointment|patient|employee|member|admin|token|secret|session|kyc|document|transaction|wallet/i;
const MAX_TABLES = 25;

function pickKey(sb, projectUrl) {
  const ref = projectUrl.replace('https://', '').split('.')[0];
  const keys = [...sb.keys.entries()];
  return (
    keys.find(([, v]) => v.ref === ref)?.[0] ||
    keys.find(([, v]) => v.kind === 'publishable')?.[0] ||
    keys.find(([, v]) => v.kind === 'anon')?.[0] ||
    null
  );
}

function authHeaders(key) {
  const h = { apikey: key };
  if (key.startsWith('eyJ')) h.authorization = `Bearer ${key}`;
  return h;
}

export async function run(ctx, add) {
  await collect(ctx);
  const sb = ctx.found.supabase;
  const fb = ctx.found.firebase;
  const { client } = ctx;

  if (!sb.urls.size && !fb.dbs.size && !fb.buckets.size) {
    add({ id: 'backend.none', title: 'Database rules', status: 'skip', summary: 'No Supabase or Firebase project was found in the site\'s code' });
    return;
  }

  for (const url of sb.urls) {
    const project = url.replace('https://', '');
    const key = pickKey(sb, url);
    if (!key) {
      add({ id: 'backend.supabase.key', title: `Supabase (${project})`, status: 'skip', summary: 'Found the project address but no public key, so nothing could be tested' });
      continue;
    }

    // Sign-up settings
    const st = await client.request(`${url}/auth/v1/settings`, { headers: authHeaders(key), maxBytes: 100000 });
    if (st.status === 200) {
      let s = {};
      try {
        s = JSON.parse(st.text);
      } catch {
        /* ignore */
      }
      const open = s.disable_signup === false;
      add({
        id: 'backend.supabase.signup',
        title: 'Email confirmation on sign-up',
        level: 'medium',
        status: open && s.mailer_autoconfirm === true ? 'fail' : 'pass',
        summary: !open
          ? 'Sign-up is turned off'
          : s.mailer_autoconfirm === true
            ? 'Anyone can create an account with any email address, without confirming it'
            : 'Sign-up is open, and emails must be confirmed',
        why: 'Rules that allow "any logged-in user" are effectively public when anyone can make an account in seconds.',
        fix: 'Turn on "Confirm email" in Supabase → Authentication → Sign In / Providers, and write rules that check auth.uid(), not just "authenticated".',
        learn: LEARN,
      });
    }

    // Tables
    const tables = [...sb.tables].slice(0, MAX_TABLES);
    if (!tables.length) {
      add({
        id: 'backend.supabase.tables',
        title: 'Tables readable by anyone',
        status: 'skip',
        summary: 'No table names were found in the code (look for .from("table") calls), so no table was tested',
      });
    } else {
      const res = await pool(tables, 4, (t) =>
        client.request(`${url}/rest/v1/${encodeURIComponent(t)}?select=*`, {
          method: 'HEAD',
          headers: { ...authHeaders(key), prefer: 'count=exact' },
        }),
      );
      const open = [];
      const blocked = [];
      tables.forEach((t, i) => {
        const r = res[i];
        const total = Number(((r.headers['content-range'] || '').split('/')[1] || '').trim());
        if ((r.status === 200 || r.status === 206) && total > 0) open.push({ t, total });
        else if (r.status === 200 || r.status === 206 || r.status === 401 || r.status === 403) blocked.push(t);
      });
      const risky = open.filter((o) => SENSITIVE.test(o.t));
      const other = open.filter((o) => !SENSITIVE.test(o.t));
      add({
        id: 'backend.supabase.tables',
        title: 'Table access (RLS)',
        level: 'critical',
        status: risky.length ? 'fail' : 'pass',
        summary: risky.length
          ? `Anyone with the public key can read ${plural(risky.length, 'table')} that look private`
          : `Tested ${plural(tables.length, 'table')}: no private-looking table is open to the public`,
        evidence: [
          ...risky.map((o) => `${o.t}: ${o.total.toLocaleString('en-IN')} rows readable without login`),
          ...other.map((o) => `${o.t}: ${o.total.toLocaleString('en-IN')} rows public (fine if this is meant to be public, like products or blog posts)`),
        ].slice(0, 12),
        why: 'The anon/publishable key is in every visitor\'s browser. Without Row Level Security, anyone can use it to read the whole table.',
        fix: 'Turn on RLS for every table (ALTER TABLE name ENABLE ROW LEVEL SECURITY;) and add policies that check auth.uid(). Then run this check again.',
        learn: LEARN,
      });
    }

    // Storage buckets
    const buckets = [...sb.buckets].slice(0, 10);
    if (buckets.length) {
      const res = await pool(buckets, 4, (b) =>
        client.request(`${url}/storage/v1/object/list/${encodeURIComponent(b)}`, {
          method: 'POST',
          headers: { ...authHeaders(key), 'content-type': 'application/json' },
          body: JSON.stringify({ prefix: '', limit: 1, offset: 0 }),
          maxBytes: 20000,
        }),
      );
      const listable = buckets.filter((b, i) => {
        if (res[i].status !== 200) return false;
        try {
          const j = JSON.parse(res[i].text);
          return Array.isArray(j) && j.length > 0;
        } catch {
          return false;
        }
      });
      add({
        id: 'backend.supabase.storage',
        title: 'Storage file lists',
        level: 'medium',
        status: listable.length ? 'fail' : 'pass',
        summary: listable.length ? `Anyone can list the files in: ${listable.join(', ')}` : `Tested ${plural(buckets.length, 'bucket')}: file lists are protected`,
        why: 'A file list shows every upload: ID cards, invoices or private photos, even ones that were never linked.',
        fix: 'Remove the SELECT policy for anon on storage.objects for that bucket, or limit it to the owner\'s own folder.',
        learn: LEARN,
      });
    }

    if (sb.rpcs.size) {
      add({
        id: 'backend.supabase.rpc',
        title: 'Database functions called from the browser',
        status: 'info',
        summary: `${[...sb.rpcs].slice(0, 8).join(', ')}. These were not called. Each one must check who is calling (auth.uid()) before it reads or changes data.`,
        learn: LEARN,
      });
    }
  }

  // Firebase Realtime Database
  for (const db of fb.dbs) {
    const r = await client.request(`${db}/.json?shallow=true`, { maxBytes: 200000 });
    let status = 'pass';
    let level = 'critical';
    let summary = 'Reading without login is blocked';
    if (r.status === 200) {
      let j = null;
      try {
        j = JSON.parse(r.text);
      } catch {
        /* ignore */
      }
      if (j && typeof j === 'object') {
        status = 'fail';
        summary = `Anyone can read the whole database (${plural(Object.keys(j).length, 'top-level key')})`;
      } else {
        status = 'fail';
        level = 'medium';
        summary = 'The rules let anyone read the database (it is empty right now)';
      }
    } else if (r.status !== 401 && r.status !== 403) {
      status = 'skip';
      summary = `Could not test (${r.status || r.error})`;
    }
    add({
      id: 'backend.firebase.rtdb',
      title: `Firebase database (${db.replace('https://', '')})`,
      level,
      status,
      summary,
      why: 'Rules like ".read": true let anyone on the internet download your data.',
      fix: 'In Firebase → Realtime Database → Rules, allow reads only for signed-in users and only for their own data (auth.uid).',
      learn: LEARN,
    });
  }

  // Firebase Storage
  for (const bucket of fb.buckets) {
    const r = await client.request(`https://firebasestorage.googleapis.com/v0/b/${bucket}/o?maxResults=1`, { maxBytes: 20000 });
    let j = null;
    try {
      j = JSON.parse(r.text);
    } catch {
      /* ignore */
    }
    const listed = r.status === 200 && j && (j.items?.length || j.prefixes?.length);
    add({
      id: 'backend.firebase.storage',
      title: `Firebase storage (${bucket})`,
      level: 'high',
      status: r.status === 200 ? (listed ? 'fail' : 'pass') : r.status === 401 || r.status === 403 ? 'pass' : 'skip',
      summary: listed ? 'Anyone can list the files in storage' : r.status === 200 ? 'Listing is allowed, but the bucket is empty' : r.status === 401 || r.status === 403 ? 'Listing files without login is blocked' : `Could not test (${r.status || r.error})`,
      why: 'Open storage rules let anyone list and download every uploaded file.',
      fix: 'In Firebase → Storage → Rules, allow read and list only for signed-in users, and only for their own folder.',
      learn: LEARN,
    });
  }
}
