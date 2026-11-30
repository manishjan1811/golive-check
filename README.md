<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
  <img alt="GoLive Check: check your website before it goes live. Security, leaked keys, SEO, privacy and RTL" src="assets/banner-light.svg" width="100%">
</picture>

<p align="center">
  <img alt="Node.js 20 or newer" src="https://img.shields.io/badge/Node.js-20%2B-8250df">
  <img alt="Zero dependencies" src="https://img.shields.io/badge/dependencies-0-8250df">
  <img alt="GitHub Action" src="https://img.shields.io/badge/GitHub-Action-1f6feb">
  <a href="https://github.com/manishjan1811/golive-check/actions/workflows/test.yml"><img alt="Tests" src="https://github.com/manishjan1811/golive-check/actions/workflows/test.yml/badge.svg"></a>
  <img alt="MIT License" src="https://img.shields.io/badge/License-MIT-1f6feb">
</p>

<p align="center">
  <b>English</b> &nbsp;·&nbsp; <a href="README.hinglish.md">Hinglish me padho</a>
</p>

<p align="center">
  <a href="#-what-is-golive-check">What is it</a> &nbsp;·&nbsp;
  <a href="#-check-a-website">Check a website</a> &nbsp;·&nbsp;
  <a href="#-understand-the-report">The report</a> &nbsp;·&nbsp;
  <a href="#-what-it-checks">What it checks</a> &nbsp;·&nbsp;
  <a href="#-use-it-in-github-actions">GitHub Action</a> &nbsp;·&nbsp;
  <a href="#-problems-and-fixes">Problems</a>
</p>

> [!CAUTION]
> **Only check websites you own, or where you have written permission.**
> GoLive Check only reads public pages, but it also asks for private files like `/.env`, and `--deep` talks to the site's database.

<br>

## 🚀 What is GoLive Check?

One command that checks a website **before you launch it** or hand it to a client.
It looks at the site the way a stranger, Google and an attacker would, and tells you what to fix, in plain words.

- 🧭 **Knows your kind of site:** online shop, WordPress, web app or simple website, and runs the checks that matter for it
- 🔑 **Catches the mistakes that hurt:** a public `.env` file, a Stripe or Supabase secret key inside the JavaScript, a `noindex` left over from staging, a missing privacy policy
- 🕸 **Reads the whole site, not just the home page:** broken links, duplicate titles, pages missing from Google, sitemap errors
- ⚡ **Checks speed:** slow server, heavy images, scripts that block the page, caching, HTTP/2, and Google PageSpeed scores if you want them
- 📱 **Opens the page like a real phone (optional):** JavaScript errors, Core Web Vitals, tracking cookies, text contrast and a screenshot
- ♿ **Checks accessibility basics:** form labels, button names, zoom, heading order and contrast
- 🔁 **Compares with last time:** what got fixed, what is new, and the score change
- 📄 **Gives you a report for your client:** one HTML file with a score, a clear list of what to fix and why
- 🧩 **Gives copy-paste fixes for your host:** Vercel, Netlify, Cloudflare, nginx, Apache or LiteSpeed (Hostinger), Next.js and Express
- 🇮🇳 **Ready for India and the Gulf:** DPDP privacy notice hints, and right-to-left checks for Arabic and Urdu sites
- 🤖 **Runs in GitHub Actions** on every deploy, with zero dependencies

![GoLive Check in the Terminal, checking a demo site that has mistakes on purpose](screenshots/terminal.png)

<br>

---

<br>

## 🏁 Check a website

### Before you start

You only need **Node.js 20 or newer**. Check it in the Terminal:

```bash
node -v
```

> You should see `v20` or a bigger number. If you see an error, install the **LTS** version from [nodejs.org](https://nodejs.org), then open a new Terminal.

### Step 1 · Open the Terminal

- **Mac:** press <kbd>Cmd</kbd> + <kbd>Space</kbd>, type **Terminal**, press <kbd>Enter</kbd>
- **Windows:** open the Start menu, type **PowerShell**, press <kbd>Enter</kbd>

### Step 2 · Run one command

Put your website in place of `example.com`:

```bash
npx github:manishjan1811/golive-check example.com
```

The first time, npx asks `Ok to proceed? (y)`. Press <kbd>y</kbd> and <kbd>Enter</kbd>.

> You should see each group being checked, and at the end a line like **Launch score 94/100 · Almost ready**.

### Step 3 · Open the report

The check saves a file called `golive-report-example.com.html` in the folder where you ran it.
Double-click it to open it in your browser. You can send this file to your client, or print it as a PDF.

> [!TIP]
> Check the **staging** site before launch, and the **live** site again right after launch. Many mistakes (a staging `noindex`, a test address in the sitemap) only show up on the live domain.

<br>

---

<br>

## 📄 Understand the report

![The HTML report: score, verdict and the preflight lights for each group](screenshots/report.png)

Every problem gets one of three colours:

| | Colour | What it means | Examples |
|:-:|---|---|---|
| 🔴 | **Must fix** | Stop. Fix it before the launch | A secret key in the JavaScript, a public `.env`, `noindex` on the live site |
| 🟡 | **Should fix** | Fix it this week | No Content-Security-Policy, no viewport tag, trackers before consent |
| ⚪ | **Nice to have** | Small improvements | No favicon, no `security.txt`, images without alt text |
| 🟢 | **Passed** | All good | |

- **Launch score (0 to 100):** more passed checks means a higher score. Serious checks count more. The score stays at **49 or below** while a critical problem is open, so a good number can never hide a leaked key.
- **Verdict:** `Not ready yet` (must-fix items are open), `Almost ready` (only should-fix items), or `Ready to go live`.
- **Headers grade (A+ to F):** next to the score, a grade for the security headers, HTTPS and cookies only. It starts at 100, loses points for each gap (no CSP: -25, no HSTS: -20…) and gets small bonus points only from 90 up. Hover over it in the HTML report to see why; the JSON has it as `headersGrade`.
- **Copy-paste header fix:** if security headers are missing, the report gives the exact lines for your host, for example a `vercel.json` block or a `.htaccess` block. The Content-Security-Policy in it is built from the files your page really loads.
- **Your name on the report:** add `--prepared-by "Your Agency"` and it appears at the top.

<br>

---

<br>

## 🔍 What it checks

More than 140 checks in 19 groups. Each one says what it found, why it matters, and how to fix it.

First, GoLive Check works out what kind of site it is looking at, and adds the checks that matter for it:

| Site type | How it knows | Extra checks |
|---|---|---|
| 🛒 **Online shop** | WooCommerce, Shopify, Magento, cart links, payment gateways | Test payment keys on the live site, refund / shipping / terms / contact pages, product data for Google |
| 📝 **CMS website** | WordPress, Joomla, Drupal, Wix, Webflow, Squarespace | Old core version, old plugins and theme, usernames on show, `xmlrpc.php`, open setup page |
| 🧪 **Web app** | Next.js, Vite, Angular, Supabase, Firebase, login pages | Keys in the JavaScript, `--deep` database rules, terms page |
| 🌐 **Website** | Everything else | All the basics below |


| Group | What it looks for |
|---|---|
| 🔒 **HTTPS & domain** | HTTPS works, certificate is valid and not expiring, old TLS 1.0 / 1.1 is off, `http://` moves to `https://`, `www` and non-`www` both work, no `http://` files on the page |
| 📧 **Email & domain** | SPF, DMARC and DKIM (so your email does not land in spam and nobody can fake it), CAA, domain renewal date, subdomains that point to a deleted service (subdomain takeover, about 30 services; for platforms like GitHub Pages, Heroku and Vercel, where it depends on the case, it says "please verify" instead of guessing) |
| 🛡 **Security settings** | HSTS (also when it is sent twice), Content-Security-Policy (every policy is graded together: `unsafe-inline`, wildcards, nonces, hashes, `strict-dynamic`, `object-src`, plus `base-uri` / `form-action` tips), clickjacking, nosniff, Referrer-Policy (unsafe values fail; not set is only a note, because browsers default to a safe value), Permissions-Policy (a note), cookie flags (Secure, HttpOnly, valid SameSite, `SameSite=None` without Secure, `__Host-` / `__Secure-` rules, cookies shared with every subdomain), CORS, software versions, debug headers (Symfony profiler, ChromeLogger logs, internal server names), debug pages and database error messages (MySQL, PostgreSQL, Oracle, SQL Server, Tomcat) on any error answer, password prompts (Basic / Digest) on plain `http://`, `security.txt`, server software that no longer gets security fixes (old PHP, Apache 2.2) |
| 🔑 **Keys & code** | Secret keys in the HTML, the JavaScript and source maps (AWS, Stripe, OpenAI, Anthropic, Supabase `service_role` / `sb_secret_`, GitHub, Slack, SendGrid, PayPal / Braintree, Facebook and Google OAuth tokens, Teams webhooks, private keys and more), `VITE_` / `NEXT_PUBLIC_` settings with secret names, public source maps, development builds, `localhost` addresses, old libraries with their known CVEs from the OSV database (about 75 libraries found by their version banner, their code, their address or their file hash with the retire.js patterns: jQuery, Bootstrap, AngularJS, Vue, React, DOMPurify, axios…, plus any versioned package from jsDelivr, unpkg or cdnjs; a match found only in the code is marked "probable", and end-of-life versions are named as such), risky third-party scripts (polyfill.io and its sister CDNs bootcdn, bootcss and staticfile, CDN files without an integrity check) |
| 📂 **Leaked files** | 42 risky files: `.env`, `.git`, `.svn`, `.hg`, `.bzr`, `CVS`, database dumps, site backups, `wp-config.php` / Joomla / Magento config copies, `.htaccess`, `nginx.conf`, `Dockerfile`, logs, `phpinfo`, editor settings. Folder listings (in every folder the page loads files from and the folders above them, on every page the crawler reads, and public storage bucket listings). Full server paths (`/var/www/html/…`, `C:\inetpub\…`) in pages, API answers and every error answer it gets (paths inside a leaked file are part of that file's finding) |
| 🗝 **Exposed configs & setup pages** | About 130 more GET-only probes converted from nuclei-templates: password and config files (`.git-credentials`, `terraform.tfstate`, `.aws/config`, `appsettings.json`…), debug pages for the stack it detects (Spring actuators, Laravel, WordPress, GraphQL tools, Next/Vite), and unfinished installers that anyone could finish to become admin. At most 60 requests by default, picked for your stack (`--exposures full` for all, `off` for none) |
| 🚪 **Admin & API doors** | phpMyAdmin, Adminer, Spring Boot actuator, Laravel Telescope, debug consoles, Swagger / OpenAPI docs, GraphQL introspection, admin pages sent along with a redirect to the login, admin logins at the addresses every bot tries first (`/admin`, `/wp-login.php`, `/api/auth/admin/login`…), found with GET, in the public API docs, in the site's code or linked from the home page (a normal customer login is only noted, with tips to protect it). Setup pages that were never finished, so anyone could create the first admin (Ghost, Metabase, Strapi, Joomla). Products that ship with a default account (Grafana, Jenkins, Tomcat Manager, MinIO, SonarQube, RabbitMQ), an open Supabase Studio and the PocketBase admin. It never tries to log in |
| 🔌 **API endpoints** | Finds the APIs the site uses (in its JavaScript, and the calls the page makes with `--browser`), then tries the names next to them (`/api/config` found, so `/api/secrets`, `/api/env`, `/api/debug`…). Reports secrets and passwords in API answers, password hashes (bcrypt, crypt, Argon2) in API and error answers, an open database (a database address with its password, or database settings such as a public `config.json`, in the page, its JavaScript or an API answer), lists of people's email addresses, open MCP servers for AI agents, public `/metrics` and loose CORS. Only GET requests (plus the one MCP handshake listed under "What it sends"), and never to endpoints whose names suggest they change data (`delete`, `pay`, `spawn`, `logout`…) |
| 🧩 **CMS & plugins** | WordPress core, plugin and theme versions (compared with wordpress.org), usernames on show, `xmlrpc.php`, open setup page; Joomla, Drupal and Magento version leaks |
| 💳 **Payments & policies** | Test payment keys or sandbox on the live site (Stripe, Razorpay, PayPal, Cashfree, PhonePe, Paytm, PayU), refund / shipping / terms / contact pages, Product data with price |
| 🔎 **SEO & sharing** | `noindex`, `robots.txt`, sitemap, title, description, canonical, WhatsApp / LinkedIn link preview, mobile viewport, favicon, text in the HTML, h1, alt text, real 404 page, "Lorem ipsum" left behind, structured data |
| 🕸 **All pages** | Reads up to 25 pages from the sitemap and links. Pages built from one template (blog posts, products) are read 3 at a time first, so every page type gets its turn (safely: follows robots.txt, including its Allow rules, never opens logout, delete or add-to-cart links). Broken links on your site and to other sites, links that go through redirects, missing or repeated titles and descriptions, h1 on every page, noindex pages listed in the sitemap, canonical, http:// files, alt text, broken sitemap addresses, and links to cloud storage or sites that were deleted, which anyone could claim (broken link hijacking). Single-page apps are crawled from the links the browser sees, with `--browser` |
| 🧭 **How complete this check is** | Says when a firewall or bot check (Cloudflare, Akamai, Imperva, Sucuri, AWS WAF), rate limits or timeouts got in the way, so a short list of problems is never mistaken for a clean site. GoLive Check slows down and retries once when a site says "too many requests" |
| ⚡ **Speed** | Server response time, HTML size, images over 300 KB, images without width / height or lazy loading, scripts that block the page, browser caching, HTTP/2 and HTTP/3, font display, third-party scripts, compression, JavaScript size. Google PageSpeed score and Core Web Vitals with `--psi` |
| ♿ **Accessibility** | Zoom not blocked, form fields with labels, buttons and links with names, heading order; text contrast with `--browser`. A check with nothing to check (no form, no image, no heading) is skipped, not counted as a pass |
| 📱 **Real browser** (`--browser`) | JavaScript errors, files that fail to load, Core Web Vitals, sideways scrolling on phones, page weight, tracking cookies before consent, a phone screenshot |
| 🍪 **Privacy & consent** | Privacy policy link, trackers that start before consent (Google Analytics, Meta Pixel, Clarity, Hotjar…), India DPDP notice basics, privacy-friendly YouTube embeds |
| 🌐 **Language & RTL** | `lang` is set and matches the text, `dir="rtl"` for Arabic, Urdu and Hebrew, UTF-8, `hreflang` links |

> [!NOTE]
> The DPDP check reads your privacy page and looks for three things the DPDP Act and Rules ask for: how to withdraw consent, who to contact about personal data, and how to complain to the Data Protection Board. These duties apply from May 2027. It is a hint list, **not legal advice**.

<br>

---

<br>

## 🔬 Deep check: Supabase and Firebase

Many new apps use Supabase or Firebase straight from the browser. The public key is fine, **but only if your database rules block strangers.** Add `--deep` to test that:

```bash
npx github:manishjan1811/golive-check example.com --deep
```

It uses only the public key found in the site's own code, and it is **read-only**:

| It checks | How |
|---|---|
| Tables anyone can read (RLS off) | Asks Supabase to **count** rows (`HEAD` with `Prefer: count=exact`). It never downloads a row |
| Sign-up without email confirmation | Reads the public auth settings |
| Storage buckets anyone can list | Asks for a list of at most 1 file |
| Firebase Realtime Database and Storage | Asks for top-level keys only (`shallow=true`) and a list of at most 1 file |

It never writes anything and never calls your database functions. Table names come from `.from("table")` calls in the JavaScript.

> [!IMPORTANT]
> Use `--deep` only on **your own** project or with written permission: it sends requests to the database, not just to the website.

### Google speed scores (optional)

Add `--psi` to also get Google PageSpeed's mobile score and Core Web Vitals (LCP, INP, CLS) from real visitors. Google's free shared quota is usually used up, so get your own free key:

1. Open [Google Cloud Console](https://console.cloud.google.com/apis/library/pagespeedonline.googleapis.com) and turn on **PageSpeed Insights API**
2. Go to **APIs & Services → Credentials → Create credentials → API key**
3. Run the check with your key:

```bash
npx github:manishjan1811/golive-check example.com --psi-key YOUR_KEY
```

> [!NOTE]
> With `--psi`, the page address is sent to Google's PageSpeed service, which opens the page to test it. "What it sends" in the expert section lists every other request.

## 📱 Real browser mode

Add `--browser` and GoLive Check also opens the home page in headless Chrome, sized like a phone (412 × 915). It uses the Chrome, Edge, Chromium or Brave already on your computer, so there is still nothing to install. It needs Node.js 22 or newer.

```bash
npx github:manishjan1811/golive-check example.com --browser
```

| It checks | Why it matters |
|---|---|
| JavaScript errors and files that fail to load | A broken script can stop a menu, a form or the checkout |
| Core Web Vitals (LCP, layout shift, blocking time) | Google ranks pages on these. Use `--psi` for Google's own numbers |
| Tracking cookies set before the visitor clicks anything | The proof privacy laws (India's DPDP, the GDPR) look for |
| Text contrast, form labels and button names after JavaScript runs | Can blind, older and low-vision visitors use the site? |
| Does the page scroll sideways on a phone? | It feels broken on mobile |

The report also shows a **phone screenshot** of the page:

![The "On a phone" part of the report: a phone screenshot of the page next to the browser results](screenshots/phone.png)

> [!NOTE]
> Browser mode runs the page's scripts like a normal visitor, in a fresh, empty Chrome profile that is deleted afterwards. Scripts from polyfill.io (a domain known to serve malware) are always blocked.

<br>

---

<br>

## 🔁 Compare with last time

Save the results as JSON, fix things, then compare:

```bash
npx github:manishjan1811/golive-check example.com --json before.json
# … fix the problems …
npx github:manishjan1811/golive-check example.com --compare before.json
```

You get **what got fixed**, **what is new** and the score change, in the terminal and at the top of the report. You can also compare two sites, for example staging with live: `--compare https://staging.example.com`.

<br>

---

<br>

## 🎨 Reports with your brand

Agencies and freelancers can put their own name on the report and send it as a PDF:

```bash
npx github:manishjan1811/golive-check clientsite.com --browser \
  --brand-name "Your Agency" --brand-logo logo.png --brand-color "#0a66c2" \
  --brand-url https://youragency.com --prepared-for "Client Name" \
  --no-credit --pdf client-report.pdf
```

The logo, colour and names go on the report, and `--pdf` saves an A4 PDF using Chrome.

<br>

---

<br>

## 🤖 Use it in GitHub Actions

Check your site after every deploy, or once a week. Save this as `.github/workflows/golive.yml`:

```yaml
name: GoLive Check
on:
  workflow_dispatch:
  schedule:
    - cron: '0 3 * * 1' # every Monday

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: manishjan1811/golive-check@v1
        with:
          url: https://example.com
          fail-on: high
      - uses: actions/upload-artifact@v7
        if: always()
        with:
          name: golive-report
          path: golive-report.html
```

The job summary shows the score and the must-fix list, and each problem appears as an annotation.

| Input | Default | What it does |
|---|---|---|
| `url` | (required) | The website to check |
| `fail-on` | `high` | Fail the job at this level or worse: `critical`, `high`, `medium`, `low` or `none` |
| `deep` | `false` | Also run the Supabase / Firebase deep check |
| `report` | `golive-report.html` | Where to save the HTML report |
| `pages` | `25` | How many pages to read (`0` = only the home page) |
| `browser` | `false` | Also run the real browser checks (Chrome is on GitHub's Ubuntu runners) |
| `json` | | Also save every result as JSON (keep it to compare next time) |
| `compare` | | An earlier JSON report to compare with |
| `prepared-for` | | Client name shown on the report |
| `prepared-by` | | Name shown on the report |
| `rules-file` | | A rules file: ignore a check, never fail on it, or always fail on it (see below) |

Outputs: `score`, `verdict` (`ready`, `almost` or `not-ready`), `must-fix`, `should-fix` and `report`. For PageSpeed scores, add a repository secret `PAGESPEED_API_KEY` and pass it to the step with `env: PAGESPEED_API_KEY: ${{ secrets.PAGESPEED_API_KEY }}`.

### Rules file: ignore, warn or always fail

Some results are accepted risks, or not your job in this pipeline. Put a rules file in your repo (one rule per line, **tab** separated, a reason is required) and pass it with `rules-file:` in the Action or `--rules` on the command line:

```text
# golive-rules.tsv
security.permissions	IGNORE	(we use no camera, microphone or location)
seo.*	WARN	(SEO is checked by the marketing team)
code.secret.*	FAIL	(a leaked key must always stop the deploy)
security.hsts	IGNORE	(staging only, production has it)	^https://staging\.
```

- `IGNORE`: left out of the score and of `fail-on`, but listed under **Ignored**, with your reason, in every report.
- `WARN`: shown as usual, but never fails the job.
- `FAIL`: a failed check always fails the job, whatever `fail-on` says.
- A `*` matches anything (`security.*`). The check ids are in the JSON report. An exact id wins over a wildcard.
- The optional 4th column is a regex for the site address, so one file can serve staging and production.
- A mistake in the file stops the run with the line number, before anything is checked.

<br>

---

<br>

## 🧯 Problems and fixes

<details>
<summary><b>"npx: command not found" or "node: command not found"</b></summary>
<br>

Node.js is not installed, or the Terminal was open before you installed it.
Install the **LTS** version from [nodejs.org](https://nodejs.org), close the Terminal, open a new one and try again.

</details>

<details>
<summary><b>"Could not open … certificate"</b></summary>
<br>

The site's SSL certificate is broken, so browsers block it too. Fix the certificate first.
To see the other results anyway, add `--insecure`.

</details>

<details>
<summary><b>"Could not open … timed out" or the site blocks the check</b></summary>
<br>

Some firewalls (for example a Cloudflare challenge page) block automated tools.
Try again with a longer time limit: `--timeout 30`. If it is your site, allow the check in the firewall for a few minutes.

</details>

<details>
<summary><b>My site is a single-page app (React, Vite) and "Text in the HTML" fails</b></summary>
<br>

That finding is real: the first HTML has almost no text, so link previews and many search tools see an empty page.
Pre-render your pages (Next.js, Astro, or a pre-render plugin for Vite) to fix it.

</details>

<details>
<summary><b>Pages behind a login are not checked</b></summary>
<br>

Right. GoLive Check reads the public home page, its JavaScript and a list of common files. It does not log in, fill forms or attack anything.
A clean report does not mean the site has no security bugs: logins, payments and APIs need a proper penetration test.

</details>

<details>
<summary><b>I just added a DNS record (SPF, DMARC) and it still says missing</b></summary>
<br>

GoLive Check asks public DNS (1.1.1.1 and 8.8.8.8), so a new record usually shows within a minute.
Check that the record name is exact (`_dmarc`, not `_dmarc.yourdomain.com` on Cloudflare) and run the check again after a few minutes.

</details>

<details>
<summary><b>The check takes a long time</b></summary>
<br>

It reads up to 25 pages and checks every link. For a quick check, use `--pages 5`, or `--pages 0` for the home page only.

</details>

<details>
<summary><b>The colours look strange in my terminal</b></summary>
<br>

Add `--no-color`.

</details>

<br>

---

<br>

## 🧑‍💻 For experts

```text
golive-check <website> [options]

Checks
  --deep                 Also test Supabase / Firebase rules found in the code (read-only)
  --browser              Also open the page in headless Chrome like a phone
  --chrome <path>        Where Chrome is, if it is not found by itself
  --psi                  Also get Google PageSpeed scores (needs a free API key)
  --psi-key <key>        PageSpeed API key (or the PAGESPEED_API_KEY variable)
  --pages <number>       Pages to read for All pages and Speed (default 25, 0 = home page)
  --only <groups>        https, domain, security, code, files, doors, exposures, api, cms, payments,
                         seo, pages, speed, browser, a11y, privacy, language, backend,
                         quality
  --offline              No outside services (osv.dev, rdap.org, wordpress.org, public
                         DNS, links to other sites, PageSpeed)
  --max-js <number>      JavaScript files to read (default 40)
  --exposures <mode>     Extra config/debug/installer probes: default (at most 60, picked
                         for your stack), full (about 180) or off
  --timeout <seconds>    Per request (default 15)
  --dns <servers>        DNS for the email checks (default 1.1.1.1,8.8.8.8; "system" = yours)
  --insecure             Keep going with a broken certificate

Reports
  --html <file>          Where to save the HTML report (default golive-report-<site>.html)
  --no-html              Do not save an HTML report
  --pdf <file>           Also save the report as a PDF (uses Chrome)
  --json <file>          Save every result as JSON ("-" prints JSON to stdout)
  --md <file>            Save a short Markdown summary (good for PR comments)
  --compare <file|site>  Compare with an earlier JSON report, or with another site
  --prepared-by <name>   Your name, shown on the report
  --prepared-for <name>  Your client's name, shown on the report
  --brand-name <name>    White-label: your agency name in place of GoLive Check
  --brand-logo <file>    White-label: your logo (PNG, JPG, WebP or SVG, up to 400 KB)
  --brand-color <#hex>   White-label: your brand colour
  --brand-url <url>      White-label: your website
  --no-credit            Leave out "Made with GoLive Check"
  --fail-on <level>      critical, high (default), medium, low or none
  --rules <file>         Rules file: IGNORE, WARN or FAIL per check id (see GitHub Actions)
  -q, --quiet            Only the score and the must-fix list
  --no-color             Turn off colours
```

**Exit codes:** `0` nothing at the `--fail-on` level, `1` problems found, `2` could not run.

**What it sends:** nearly everything is a GET or HEAD request. The only POST requests are one MCP handshake (`initialize`, no tool is called) to `/mcp` and `/api/mcp`, a read-only GraphQL schema question to at most 5 GraphQL addresses (asked with GET first, and with POST only when the server refuses GET), and the list of libraries it found to osv.dev. It never logs in and never sends attack payloads. The rest: up to 25 page loads (`--pages`), about 30 GET requests to API paths the site uses and the names next to them, with `--browser` one full page load in Chrome (including the page's own third-party scripts), the names and versions of JavaScript libraries it finds to osv.dev, HEAD requests to check where links go (at most 30 to other sites), the site's own JavaScript (lazy chunks too, up to `--max-js`), about 90 small requests for known files, folders, login and admin pages, up to 60 more for the exposures pack (`--exposures full`: about 180, `off`: none), DNS lookups for the email records (through 1.1.1.1 and 8.8.8.8, so a record you just added shows at once), one renewal-date lookup on rdap.org, version lookups on api.wordpress.org for WordPress sites, and the deep-check requests if you ask for them. Secrets are always masked in every output (`sk_live_DE…0000`).

**Run from a clone:**

```bash
git clone https://github.com/manishjan1811/golive-check.git
cd golive-check
node bin/golive-check.js example.com
npm test                       # 128 tests, no install needed
node demo/server.js bad 4400   # a local web app full of mistakes, to try it safely
node demo/server.js shop 4401  # a local WordPress shop full of mistakes
```

<br>

---

<br>

## 🤝 Related tools

| | Project | What it does |
|:-:|---|---|
| 🐞 | **[Bugbro](https://github.com/manishjan1811/Bugbro)** | Checks a website for common security problems, with a simple web page that shows every command |
| 🧰 | **[Vaptools](https://github.com/manishjan1811/Vaptools)** | Installs 49 web-pentest tools with one command |
| 📚 | **[VAPT_Notes](https://manishjan1811.github.io/vapt-notes/)** | Learn what each finding means, with test steps and fixes. GoLive Check links to it from the report |

If GoLive Check saved a launch, a ⭐ helps others find it.

<br>

---

<br>

<p align="center">
  Made by <b>Manish Jangra</b>, VAPT analyst (CEH, CRTA) and full-stack developer.
  <br>
  Available for web, API and network penetration testing, and full-stack projects: <a href="https://manishjangra.life">manishjangra.life</a>
  <br><br>
  Released under the <a href="LICENSE">MIT License</a>. Some detection patterns are adapted from OWASP ZAP, nuclei-templates and retire.js: see <a href="THIRD_PARTY_NOTICES.md">THIRD_PARTY_NOTICES.md</a>
</p>
