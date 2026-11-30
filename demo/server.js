// Two tiny local websites for trying GoLive Check and for the tests:
//   bad  = full of launch mistakes on purpose
//   good = a site that passes
//   shop = a WordPress + WooCommerce shop with typical launch mistakes
// Run: node demo/server.js bad 4400   (then: golive-check http://127.0.0.1:4400)
//
// The fake keys are built at runtime from harmless parts, so this file never
// contains anything that looks like a real secret.
import http from 'node:http';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const fakeJwt = (payload) => ['eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9', b64(payload), 'ZmFrZS1zaWduYXR1cmUtb25seS1mb3ItZGVtbw'].join('.');
const REF = 'demoprojectref000000';

export const FAKE = {
  ref: REF,
  serviceRole: fakeJwt({ iss: 'supabase', ref: REF, role: 'service_role', iat: 1700000000, exp: 2000000000 }),
  anon: fakeJwt({ iss: 'supabase', ref: REF, role: 'anon', iat: 1700000000, exp: 2000000000 }),
  stripe: ['sk', 'live', 'DEMO0000000000000000000000'].join('_'),
  razorpayTest: ['rzp', 'test', 'DEMO0000000000'].join('_'),
  dbUrl: ['postgres://shop', ':', 'Demo-Pass-123', '@db.internal:5432/shop'].join(''),
  dbPass: ['Demo', 'Prod', 'Pass', '456'].join('-'),
  bcrypt: ['$2b$10$', 'DemoSaltDemoSaltDemoSa', 'DemoHashDemoHashDemoHashDemoHas'].join(''),
  braintree: ['access_token', '$production$', 'demo00demo00demo', '$', '0123456789abcdef0123456789abcdef'].join(''),
};

const LONG_AR = 'مرحبا بكم في متجرنا الجديد. نحن نبيع أفضل المنتجات بأفضل الأسعار في المدينة، مع توصيل سريع إلى باب منزلك.';

function badSite(req, res, host) {
  const base = {
    'content-type': 'text/html; charset=utf-8',
    server: 'nginx/1.18.0',
    'x-powered-by': 'PHP/7.4.3',
    'x-debug-token': 'a1b2c3', // the Symfony profiler is on
  };
  const origin = req.headers.origin;
  if (origin) {
    base['access-control-allow-origin'] = origin;
    base['access-control-allow-credentials'] = 'true';
  }
  const path = new URL(req.url, `http://${host}`).pathname;
  const send = (status, type, body, extra = {}) => {
    res.writeHead(status, { ...base, 'content-type': type, ...extra });
    res.end(body);
  };
  switch (path) {
    case '/assets/index-demo.js':
      return send(
        200,
        'application/javascript',
        `import{createClient as c}from"./vendor-demo.js";const s=c("https://${REF}.supabase.co","${FAKE.serviceRole}");` +
          `const pay={key:"${FAKE.stripe}"};s.from("profiles").select("*");s.from("orders").select("*");` +
          `s.storage.from("avatars").list();const lazy=()=>import("./chunk-lazy.js");\n//# sourceMappingURL=index-demo.js.map`,
      );
    case '/assets/vendor-demo.js':
      return send(200, 'application/javascript', 'export function createClient(u,k){return{from(){return{select(){}}},storage:{from(){return{list(){}}}}}}');
    case '/assets/chunk-lazy.js':
      return send(200, 'application/javascript', 'export const cfg={name:"VITE_SUPABASE_SERVICE_ROLE_KEY",api:"http://localhost:8000/api"};fetch("/api/config");fetch("/api/users");fetch("/api/orders/cancel");fetch("/api/products/search");export const logIn=(b)=>fetch("/api/auth/login",{method:"POST",body:b});');
    case '/api/products/search':
      // An API error that shows the database error and where the code lives.
      return send(500, 'application/json', JSON.stringify({ error: "ER_PARSE_ERROR: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '' at line 1", stack: 'Error: ER_PARSE_ERROR\n    at Query.run (/srv/shop/src/db.js:41:13)' }));
    case '/manager/html':
      // Tomcat Manager behind a password prompt on plain http://
      return send(401, 'text/html', '<html><head><title>401 Unauthorized</title></head><body><h1>401 Unauthorized</h1><p>You are not authorized to view this page. Check the roles in conf/tomcat-users.xml (Apache Tomcat).</p></body></html>', { 'www-authenticate': 'Basic realm="Tomcat Manager Application"' });
    case '/ghost/api/admin/authentication/setup/':
      // A Ghost blog whose setup was never finished.
      return send(200, 'application/json', JSON.stringify({ setup: [{ status: false }] }));
    case '/config.json':
      // Database settings in a public file (the "Open database" check).
      return send(200, 'application/json', JSON.stringify({ production: { username: 'shop_admin', password: FAKE.dbPass, database: 'shop_prod', host: 'mysql.shop-demo.example', dialect: 'mysql' } }));
    case '/login':
      // A normal customer login (only "info").
      return send(200, 'text/html; charset=utf-8', '<!doctype html><html lang="en"><head><title>Log in</title></head><body><form method="post" action="/login"><input name="email"><input type="password" name="password"><button>Log in</button></form></body></html>');
    case '/admin':
      // Redirects to the login, but sends the admin page too (execution after redirect).
      return send(302, 'text/html', '<html><body><h1>Shop admin</h1><table><tr><td>Orders today</td><td>42</td></tr></table><a href="/admin/orders">Orders</a> <a href="/admin/users">Users</a></body></html>', { location: '/admin/login' });
    case '/admin/login':
      // An admin login at the address every bot tries first.
      return send(200, 'text/html; charset=utf-8', '<!doctype html><html lang="en"><head><title>Admin</title></head><body><form method="post"><input name="user"><input type="password" name="pass"><button>Sign in</button></form></body></html>');
    case '/static/vendor/':
      // Folder listing in a parent folder of a file the home page loads.
      return send(200, 'text/html', '<html><head><title>Index of /static/vendor/</title></head><body><h1>Index of /static/vendor/</h1><a href="/static/">../</a><a href="/static/vendor/slick/">slick/</a><a href="/static/vendor/old-backup.zip">old-backup.zip</a></body></html>');
    case '/info.php':
      // A leftover file that crashes and shows where the code lives on the disk.
      return send(500, 'text/html', '<br />\n<b>Fatal error</b>:  Uncaught Error: Call to undefined function mysql_connect() in /var/www/shop/info.php:3\nStack trace:\n#0 {main}\n  thrown in <b>/var/www/shop/info.php</b> on line <b>3</b><br />');
    case '/api/config':
      return send(200, 'application/json', JSON.stringify({ db: FAKE.dbUrl, region: 'ap-south-1', features: { chat: true } }));
    case '/api/secrets':
      return send(200, 'application/json', JSON.stringify({ paymentToken: FAKE.braintree, mailer: { apiToken: 'demo0000demo0000demo0000' } }));
    case '/api/users':
      return send(200, 'application/json', JSON.stringify([1, 2, 3, 4].map((i) => ({ id: i, email: `user${i}@shop-customer.test`, password_hash: FAKE.bcrypt.slice(0, -1) + i }))));
    case '/api/orders/cancel':
      return send(500, 'text/plain', 'This must never be called by a scanner');
    case '/api/mcp':
      if (req.method === 'POST') return send(200, 'application/json', JSON.stringify({ jsonrpc: '2.0', id: 1, result: { protocolVersion: '2025-06-18', serverInfo: { name: 'demo-tools', version: '1.0' }, capabilities: { tools: {} } } }));
      return send(405, 'text/plain', 'POST only');
    case '/.svn/entries':
      return send(200, 'application/octet-stream', '12\n');
    case '/.htaccess':
      return send(200, 'application/octet-stream', 'RewriteEngine On\nRewriteRule ^admin$ /secret-admin [L]\n');
    case '/assets/index-demo.js.map':
      return send(
        200,
        'application/json',
        JSON.stringify({ version: 3, sources: ['src/main.jsx', 'src/lib/supabase.js'], sourcesContent: ['// app', '// db client'], mappings: 'AAAA' }),
      );
    case '/.env':
      return send(200, 'text/plain', 'DATABASE_URL=postgres://demo:demo@localhost/demo\nSTRIPE_SECRET=demo\n');
    case '/.git/HEAD':
      return send(200, 'text/plain', 'ref: refs/heads/main\n');
    case '/robots.txt':
      return send(200, 'text/plain', 'User-agent: *\nDisallow: /\n');
    case '/uploads/':
      return send(200, 'text/html', '<html><head><title>Index of /uploads/</title></head><body><h1>Index of /uploads/</h1><a href="id-card.jpg">id-card.jpg</a></body></html>');
    default:
      // Every other address shows the home page with "200 OK" (a soft 404).
      return send(
        200,
        'text/html; charset=utf-8',
        `<!doctype html>
<html lang="ar">
<head>
<meta charset="utf-8">
<title>Vite + React</title>
<meta name="robots" content="noindex, nofollow">
<link rel="canonical" href="https://my-shop-staging.vercel.app/">
<script async src="https://www.googletagmanager.com/gtag/js?id=G-DEMO000000"></script>
<script>window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments)}gtag('js',new Date());gtag('config','G-DEMO000000');</script>
<script type="module" src="/assets/index-demo.js"></script>
<link rel="stylesheet" href="/static/vendor/slick/slick.css">
<script type="application/ld+json">{ "name": "Broken JSON", }</script>
</head>
<body>
<h1>متجر تجريبي</h1>
<p>${LONG_AR}</p>
<p>${LONG_AR}</p>
<p>Lorem ipsum dolor sit amet, consectetur adipiscing elit.</p>
<form action="/subscribe"><input type="email" name="email"><input type="tel" name="phone"></form>
<img src="/hero.png">
<iframe src="https://www.youtube.com/embed/DEMOVIDEO00"></iframe>
</body>
</html>`,
        { 'set-cookie': 'session=demo123; Path=/' },
      );
  }
}

function goodSite(req, res, host) {
  const origin = `http://${host}`;
  const base = {
    'content-security-policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; object-src 'none'",
    'x-frame-options': 'DENY',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'strict-origin-when-cross-origin',
    'permissions-policy': 'camera=(), microphone=(), geolocation=()',
  };
  const path = new URL(req.url, origin).pathname;
  const send = (status, type, body, extra = {}) => {
    const gzip = /gzip/.test(req.headers['accept-encoding'] || '') && body.length > 1000;
    const data = gzip ? zlib.gzipSync(body) : body;
    res.writeHead(status, { ...base, 'content-type': type, ...(gzip ? { 'content-encoding': 'gzip' } : {}), ...extra });
    res.end(data);
  };
  const page = (title, main, desc = 'Gentle dental care in Jaipur: check-ups, cleaning, fillings and braces. Book a visit online in under a minute.') => `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<meta name="description" content="${desc}">
<link rel="canonical" href="${origin}${path}">
<link rel="icon" href="/favicon.svg">
<meta property="og:title" content="${title}">
<meta property="og:description" content="Gentle dental care in Jaipur.">
<meta property="og:image" content="${origin}/og.png">
<script type="application/ld+json">{"@context":"https://schema.org","@type":"Dentist","name":"Sharma Dental Clinic"}</script>
<script src="/assets/app.js" defer></script>
</head>
<body>
${main}
<footer><a href="/privacy">Privacy policy</a> · <a href="/contact">Contact us</a></footer>
</body>
</html>`;
  switch (path) {
    case '/':
      return send(
        200,
        'text/html; charset=utf-8',
        page(
          'Sharma Dental Clinic | Dentist in Jaipur',
          `<h1>Gentle dental care in Jaipur</h1><p>Check-ups, cleaning, fillings and braces for the whole family. Open six days a week, with evening slots for working people. Book a visit online in under a minute, or call the clinic.</p><img src="/clinic.jpg" alt="The clinic reception" width="800" height="500">`,
        ),
        { 'set-cookie': 'session=demo123; Path=/; HttpOnly; SameSite=Lax' },
      );
    case '/privacy':
      return send(
        200,
        'text/html; charset=utf-8',
        page(
          'Privacy policy | Sharma Dental Clinic',
          `<h1>Privacy policy</h1><p>We collect your name, phone number and appointment details only to book and manage your visits. We do not sell your data and we do not use tracking cookies.</p>
<p>You can withdraw your consent at any time by writing to us, and we will stop using your data, except where the law requires us to keep records.</p>
<p>Questions about your personal data? Contact our Grievance Officer at privacy@sharmadental.example. If you are not happy with our answer, you can complain to the Data Protection Board of India.</p>`,
          'How Sharma Dental Clinic collects, uses and protects your personal data, and how to withdraw consent.',
        ),
      );
    case '/contact':
      return send(
        200,
        'text/html; charset=utf-8',
        page('Contact | Sharma Dental Clinic', '<h1>Contact us</h1><p>Call or WhatsApp us, or visit the clinic on MI Road, Jaipur. We answer within one working day.</p>', 'Phone, WhatsApp and address of Sharma Dental Clinic on MI Road, Jaipur.'),
      );
    case '/assets/app.js':
      return send(200, 'application/javascript', 'document.documentElement.classList.add("js");', { 'cache-control': 'public, max-age=31536000, immutable' });
    case '/favicon.svg':
      return send(200, 'image/svg+xml', '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><circle cx="8" cy="8" r="7"/></svg>', { 'cache-control': 'public, max-age=604800' });
    case '/robots.txt':
      return send(200, 'text/plain', `User-agent: *\nAllow: /\nSitemap: ${origin}/sitemap.xml\n`);
    case '/sitemap.xml':
      return send(
        200,
        'application/xml',
        `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${origin}/</loc></url><url><loc>${origin}/privacy</loc></url><url><loc>${origin}/contact</loc></url></urlset>`,
      );
    case '/.well-known/security.txt':
      return send(200, 'text/plain', `Contact: mailto:security@sharmadental.example\nExpires: ${new Date(Date.now() + 200 * 86400000).toISOString()}\n`);
    default:
      return send(404, 'text/html; charset=utf-8', page('Page not found | Sharma Dental Clinic', '<h1>Page not found</h1>'));
  }
}

// A WordPress + WooCommerce shop with typical launch mistakes.
const RZP_TEST = ['rzp', 'test', 'DEMO0000000000'].join('_');
const WP_API = {
  '/wpapi/core/version-check/1.7/': { offers: [{ current: '6.8.2' }] },
  'contact-form-7': { version: '6.1' },
  woocommerce: { version: '10.2.1' },
  storefront: { version: '4.6.1' },
};

const OSV_HITS = { 'jquery@1.12.4': 'GHSA-gxr4-xjj5-5px2', 'jquery-ui@1.12.1': 'GHSA-9gj3-hwp5-pmwc' };
const OSV_VULNS = {
  'GHSA-gxr4-xjj5-5px2': {
    id: 'GHSA-gxr4-xjj5-5px2',
    aliases: ['CVE-2020-11022'],
    summary: 'Potential XSS vulnerability in jQuery',
    database_specific: { severity: 'MODERATE' },
    affected: [{ package: { name: 'jquery', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '1.2.0' }, { fixed: '3.5.0' }] }] }],
  },
  'GHSA-9gj3-hwp5-pmwc': {
    id: 'GHSA-9gj3-hwp5-pmwc',
    aliases: ['CVE-2021-41184'],
    summary: 'XSS in the of option of the .position() util in jQuery UI',
    database_specific: { severity: 'MODERATE' },
    affected: [{ package: { name: 'jquery-ui', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.13.0' }] }] }],
  },
};

function shopSite(req, res, host) {
  const url = new URL(req.url, `http://${host}`);
  const path = url.pathname;
  const send = (status, type, body, extra = {}) => {
    res.writeHead(status, { 'content-type': type, server: 'Apache', ...extra });
    res.end(body);
  };
  const page = (title, main, head = '') => `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<meta name="description" content="Handmade cotton shirts from Jaipur, block-printed by local artisans and shipped across India in 3 days.">
<meta name="generator" content="WordPress 6.2.1">
<link rel="https://api.w.org/" href="/wp-json/">
<link rel="stylesheet" href="/wp-content/themes/storefront/style.css?ver=4.1.0">
<script src="/wp-includes/js/jquery/jquery.min.js?ver=1.12.4"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/jqueryui/1.12.1/jquery-ui.min.js"></script>
<script src="https://cdn.polyfill.io/v3/polyfill.min.js"></script>
<script src="/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.7"></script>
<script src="/wp-content/plugins/woocommerce/assets/js/frontend/cart.min.js?ver=8.0.0"></script>
<script src="https://checkout.razorpay.com/v1/checkout.js"></script>
<script>var rzpOptions = { key: "${RZP_TEST}", currency: "INR" };</script>
${head}
</head>
<body class="home woocommerce">
${main}
<footer><a href="/privacy-policy/">Privacy policy</a> · <a href="/terms/">Terms</a></footer>
</body>
</html>`;
  if (path.startsWith('/osv/')) {
    // A tiny stand-in for api.osv.dev, so the tests work offline.
    if (path === '/osv/v1/querybatch' && req.method === 'POST') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const q = JSON.parse(body || '{}').queries || [];
        const results = q.map((x) => (OSV_HITS[`${x.package.name}@${x.version}`] ? { vulns: [{ id: OSV_HITS[`${x.package.name}@${x.version}`] }] } : {}));
        send(200, 'application/json', JSON.stringify({ results }));
      });
      return undefined;
    }
    const v = OSV_VULNS[path.split('/').pop()];
    return v ? send(200, 'application/json', JSON.stringify(v)) : send(404, 'application/json', '{"code":5,"message":"Bug not found."}');
  }
  if (path.startsWith('/wpapi/')) {
    const slug = url.searchParams.get('request[slug]');
    const body = WP_API[path] || WP_API[slug];
    return body ? send(200, 'application/json', JSON.stringify(body)) : send(404, 'application/json', '{"error":"Plugin not found."}');
  }
  switch (path) {
    case '/':
      return send(200, 'text/html; charset=utf-8', page('Jaipur Cotton Shirts | Handmade block-print shirts',
        '<h1>Handmade cotton shirts</h1><p>Block-printed in Jaipur. Free shipping across India.</p><img src="/wp-content/uploads/hero.jpg" alt="Shirts"><a href="/shop/">Shop</a> <a href="/cart/">Cart</a> <a href="/product/blue-shirt/">Blue shirt</a> <a href="/old-offer/">Diwali offer</a> <a href="/about">About</a> <a href="/my-account/">My account</a> <a href="/?add-to-cart=12">Quick buy</a> <a href="/wp-login.php?action=logout">Log out</a> <a href="https://partner-shop.invalid/">Our partner</a> <button>Add to cart</button>'));
    case '/shop/':
      return send(200, 'text/html; charset=utf-8', page('Jaipur Cotton Shirts | Handmade block-print shirts', '<h1>Shop</h1><a href="/product/blue-shirt/">Blue shirt</a>'));
    case '/cart/':
      return send(200, 'text/html; charset=utf-8', page('Cart | Jaipur Cotton Shirts', '<h1>Cart</h1>', '<meta name="robots" content="noindex, follow">'));
    case '/about':
      return send(301, 'text/html', '', { location: '/about/' });
    case '/about/':
      return send(200, 'text/html; charset=utf-8', page('About | Jaipur Cotton Shirts', '<h1>About us</h1><p>A family workshop in Sanganer since 1998.</p>'));
    case '/my-account/':
      return send(200, 'text/html; charset=utf-8', page('My account', '<h1>My account</h1>'));
    case '/robots.txt':
      return send(200, 'text/plain', `User-agent: *\nDisallow: /my-account/\nSitemap: http://${host}/sitemap.xml\n`);
    case '/sitemap.xml':
      return send(200, 'application/xml', `<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${['/', '/shop/', '/cart/', '/product/blue-shirt/', '/discontinued/'].map((p) => `<url><loc>http://${host}${p}</loc></url>`).join('')}</urlset>`);
    case '/wp-content/uploads/hero.jpg': {
      const img = Buffer.alloc(1_400_000);
      res.writeHead(200, { 'content-type': 'image/jpeg', 'content-length': img.length });
      return res.end(req.method === 'HEAD' ? undefined : img);
    }
    case '/product/blue-shirt/':
      return send(200, 'text/html; charset=utf-8', page('Blue shirt | Jaipur Cotton Shirts', '<h1>Blue shirt</h1>',
        '<script type="application/ld+json">{"@context":"https://schema.org","@type":"Product","name":"Blue shirt"}</script>'));
    case '/wp-json/wp/v2/users':
      return send(200, 'application/json', JSON.stringify([{ id: 1, slug: 'admin' }, { id: 2, slug: 'shopmanager' }]));
    case '/xmlrpc.php':
      return send(405, 'text/plain', 'XML-RPC server accepts POST requests only.');
    case '/wp-admin/install.php':
      return send(200, 'text/html', '<h1>Already Installed</h1><p>You appear to have already installed WordPress.</p>');
    case '/wp-content/plugins/contact-form-7/readme.txt':
      return send(200, 'text/plain', '=== Contact Form 7 ===\nStable tag: 5.7\n');
    case '/wp-content/plugins/woocommerce/readme.txt':
      return send(403, 'text/html', 'Forbidden');
    case '/wp-content/themes/storefront/style.css':
      return send(200, 'text/css', '/*\nTheme Name: Storefront\nVersion: 4.1.0\n*/');
    case '/wp-content/uploads/':
      return send(200, 'text/html', '<html><head><title>Index of /wp-content/uploads</title></head><body><h1>Index of /wp-content/uploads</h1></body></html>');
    case '/phpmyadmin/':
      return send(200, 'text/html', '<html><head><title>phpMyAdmin</title></head><body><form method="post"><input name="pma_username"><input type="password" name="pma_password"></form></body></html>');
    case '/swagger.json':
      return send(200, 'application/json', JSON.stringify({ openapi: '3.0.0', paths: { '/api/orders': {} } }));
    case '/graphql':
      if (req.method === 'POST') return send(200, 'application/json', JSON.stringify({ data: { __schema: { queryType: { name: 'Query' } } } }));
      return send(400, 'application/json', '{"errors":[{"message":"POST only"}]}');
    case '/wp-login.php':
      return send(200, 'text/html', '<form id="loginform"><input name="log"><input type="password" name="pwd"></form>');
    default:
      return send(404, 'text/html; charset=utf-8', page('Page not found', '<h1>Page not found</h1>'));
  }
}

/** Start a demo site. Returns { url, close }. */
export function startDemo(mode = 'bad', port = 0) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const host = req.headers.host || `127.0.0.1:${server.address().port}`;
      ({ good: goodSite, shop: shopSite }[mode] || badSite)(req, res, host);
    });
    server.listen(port, '127.0.0.1', () => {
      const url = `http://127.0.0.1:${server.address().port}`;
      resolve({ url, close: () => new Promise((r) => server.close(r)) });
    });
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const mode = ['good', 'shop'].includes(process.argv[2]) ? process.argv[2] : 'bad';
  const port = Number(process.argv[3] || 4400);
  startDemo(mode, port).then(({ url }) => {
    console.log(`Demo "${mode}" site running at ${url}`);
    console.log(`Now try: node bin/golive-check.js ${url}`);
  });
}
