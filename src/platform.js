// Works out where the site is hosted, so the header fix comes in the right format.

export const PLATFORMS = {
  vercel: 'Vercel',
  netlify: 'Netlify',
  cloudflare: 'Cloudflare',
  'github-pages': 'GitHub Pages',
  nginx: 'nginx',
  apache: 'Apache / LiteSpeed',
  nextjs: 'Next.js (self-hosted)',
  express: 'Express (Node.js)',
  generic: 'Not detected',
};

export function detectPlatform(page) {
  const h = page.headers || {};
  const server = (h.server || '').toLowerCase();
  const powered = (h['x-powered-by'] || '').toLowerCase();
  if (h['x-vercel-id'] || server.includes('vercel')) return 'vercel';
  if (h['x-nf-request-id'] || server.includes('netlify')) return 'netlify';
  if (server.includes('github.com') || h['x-github-request-id']) return 'github-pages';
  if (powered.includes('next.js')) return 'nextjs';
  if (powered.includes('express')) return 'express';
  if (server.includes('litespeed') || server.includes('apache')) return 'apache';
  if (server.includes('nginx') || server.includes('openresty')) return 'nginx';
  if (h['cf-ray'] || server.includes('cloudflare')) return 'cloudflare';
  return 'generic';
}

const ANALYTICS = {
  script: ['https://www.googletagmanager.com'],
  connect: ['https://*.google-analytics.com', 'https://*.analytics.google.com', 'https://*.googletagmanager.com'],
  img: ['https://*.google-analytics.com', 'https://*.googletagmanager.com'],
};

/** A starting Content-Security-Policy built from what the page really loads. */
export function suggestCsp(ctx) {
  const set = () => new Set(["'self'"]);
  const s = { script: set(), style: set(), img: set(), font: set(), connect: set(), frame: new Set() };
  s.img.add('data:');
  s.font.add('data:');
  const addOrigin = (bucket, ref) => {
    try {
      const u = new URL(ref, ctx.url);
      if ((u.protocol === 'https:' || u.protocol === 'http:') && u.origin !== ctx.origin) bucket.add(u.origin);
    } catch {
      /* ignore */
    }
  };
  const { doc } = ctx;
  for (const sc of doc.scripts) if (sc.attrs.src) addOrigin(s.script, sc.attrs.src);
  for (const t of doc.tags) {
    const rel = (t.attrs.rel || '').toLowerCase();
    if (t.name === 'link' && rel.includes('stylesheet') && t.attrs.href) addOrigin(s.style, t.attrs.href);
    if (t.name === 'link' && rel.includes('modulepreload') && t.attrs.href) addOrigin(s.script, t.attrs.href);
    if (t.name === 'iframe' && t.attrs.src) addOrigin(s.frame, t.attrs.src);
  }
  if (doc.styles.length || doc.tags.some((t) => 'style' in t.attrs)) s.style.add("'unsafe-inline'");
  if ([...s.style].some((o) => o.includes('fonts.googleapis.com'))) s.font.add('https://fonts.gstatic.com');
  if (/googletagmanager\.com|google-analytics\.com/.test(doc.html)) {
    ANALYTICS.script.forEach((o) => s.script.add(o));
    ANALYTICS.connect.forEach((o) => s.connect.add(o));
    ANALYTICS.img.forEach((o) => s.img.add(o));
  }
  for (const u of ctx.found.supabase.urls) {
    s.connect.add(u);
    s.connect.add(u.replace(/^https:/, 'wss:'));
  }
  if (ctx.found.firebase.used) {
    ['https://*.googleapis.com', 'https://*.firebaseio.com', 'wss://*.firebaseio.com', 'https://*.firebasedatabase.app'].forEach((o) =>
      s.connect.add(o),
    );
  }
  const inline = doc.scripts.filter(
    (sc) => !sc.attrs.src && sc.content.trim() && !/json/i.test(sc.attrs.type || ''),
  ).length;

  const parts = [
    "default-src 'self'",
    `script-src ${[...s.script].join(' ')}`,
    `style-src ${[...s.style].join(' ')}`,
    `img-src ${[...s.img].join(' ')} https:`,
    `font-src ${[...s.font].join(' ')}`,
    `connect-src ${[...s.connect].join(' ')}`,
  ];
  if (s.frame.size) parts.push(`frame-src ${[...s.frame].join(' ')}`);
  parts.push("frame-ancestors 'self'", "base-uri 'self'", "form-action 'self'", "object-src 'none'");
  return { policy: parts.join('; '), inlineScripts: inline };
}

function quoteJs(v) {
  return `"${v.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

/** Format a list of [name, value] headers for the detected host. */
export function formatHeaders(platform, headers, csp) {
  const lines = (fn) => headers.map(([k, v]) => fn(k, v)).join('\n');
  switch (platform) {
    case 'vercel':
      return {
        file: 'vercel.json',
        text: JSON.stringify({ headers: [{ source: '/(.*)', headers: headers.map(([key, value]) => ({ key, value })) }] }, null, 2),
        note: 'Merge this into vercel.json at the root of your project, then deploy again.',
      };
    case 'netlify':
      return {
        file: '_headers',
        text: `/*\n${lines((k, v) => `  ${k}: ${v}`)}`,
        note: 'Save this as a file called _headers in your publish folder (for example public/), then deploy again.',
      };
    case 'cloudflare':
      return {
        file: '_headers',
        text: `/*\n${lines((k, v) => `  ${k}: ${v}`)}`,
        note: 'On Cloudflare Pages, save this as _headers in your build output folder. If Cloudflare only sits in front of another server, add the same headers in Rules → Transform Rules → Response headers instead.',
      };
    case 'nginx':
      return {
        file: 'nginx config (server block)',
        text: lines((k, v) => `add_header ${k} "${v}" always;`),
        note: 'Add these lines inside your server { } block, then run: sudo nginx -t && sudo systemctl reload nginx',
      };
    case 'apache':
      return {
        file: '.htaccess',
        text: `<IfModule mod_headers.c>\n${lines((k, v) => `  Header always set ${k} "${v}"`)}\n</IfModule>`,
        note: 'Add this to the .htaccess file in your website root (works on Apache and LiteSpeed hosting such as Hostinger).',
      };
    case 'nextjs':
      return {
        file: 'next.config.js',
        text: `// inside your Next.js config object\nasync headers() {\n  return [\n    {\n      source: '/(.*)',\n      headers: [\n${lines(
          (k, v) => `        { key: '${k}', value: ${quoteJs(v)} },`,
        )}\n      ],\n    },\n  ];\n},`,
        note: 'Add this to next.config.js, then build and deploy again.',
      };
    case 'express':
      return {
        file: 'server.js',
        text: `app.use((req, res, next) => {\n${lines((k, v) => `  res.setHeader('${k}', ${quoteJs(v)});`)}\n  next();\n});`,
        note: 'Put this before your routes. The helmet package does the same job if you prefer a library.',
      };
    case 'github-pages': {
      const metaCsp = csp ? csp.replace(/;\s*frame-ancestors [^;]+/, '') : null;
      return {
        file: null,
        text: metaCsp ? `<meta http-equiv="Content-Security-Policy" content="${metaCsp}">` : '',
        note: 'GitHub Pages does not let you set response headers. Put Cloudflare in front of it, or move to Netlify, Vercel or Cloudflare Pages. You can still add a CSP with this meta tag in <head> (test it first: a wrong CSP breaks the page).',
      };
    }
    default:
      return {
        file: 'nginx config (server block)',
        text: lines((k, v) => `add_header ${k} "${v}" always;`),
        note: 'This is the nginx format. On Apache or LiteSpeed hosting, use .htaccess lines like: Header always set Name "value"',
      };
  }
}
