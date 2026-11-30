<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-hinglish-dark.svg">
  <img alt="GoLive Check: website live karne se pehle check karo. Security, leaked keys, SEO, privacy aur RTL" src="assets/banner-hinglish-light.svg" width="100%">
</picture>

<p align="center">
  <img alt="Node.js 20 ya naya" src="https://img.shields.io/badge/Node.js-20%2B-8250df">
  <img alt="Zero dependencies" src="https://img.shields.io/badge/dependencies-0-8250df">
  <img alt="GitHub Action" src="https://img.shields.io/badge/GitHub-Action-1f6feb">
  <a href="https://github.com/manishjan1811/golive-check/actions/workflows/test.yml"><img alt="Tests" src="https://github.com/manishjan1811/golive-check/actions/workflows/test.yml/badge.svg"></a>
  <img alt="MIT License" src="https://img.shields.io/badge/License-MIT-1f6feb">
</p>

<p align="center">
  <a href="README.md">Read in English</a> &nbsp;·&nbsp; <b>Hinglish</b>
</p>

<p align="center">
  <a href="#-golive-check-kya-hai">Kya hai</a> &nbsp;·&nbsp;
  <a href="#-website-check-karo">Check karo</a> &nbsp;·&nbsp;
  <a href="#-report-kaise-samjhein">Report</a> &nbsp;·&nbsp;
  <a href="#-kya-kya-check-hota-hai">Kya check hota hai</a> &nbsp;·&nbsp;
  <a href="#-github-actions-me-chalao">GitHub Action</a> &nbsp;·&nbsp;
  <a href="#-problems-aur-unke-fix">Problems</a>
</p>

> [!CAUTION]
> **Sirf wahi websites check karo jo tumhari hain, ya jinki likhit permission hai.**
> GoLive Check sirf public pages padhta hai, par `/.env` jaisi private files bhi maangta hai, aur `--deep` site ke database se baat karta hai.

<br>

## 🚀 GoLive Check kya hai?

Ek command, jo website ko **launch karne se pehle** (ya client ko dene se pehle) check karti hai.
Ye site ko waise dekhta hai jaise ek anjaan visitor, Google aur ek attacker dekhega, aur simple shabdon me batata hai kya fix karna hai.

- 🧭 **Site ka type pehchanta hai:** online shop, WordPress, web app ya simple website, aur usi ke hisaab se checks chalata hai
- 🔑 **Wo galtiyan pakadta hai jo nuksaan karti hain:** public `.env` file, JavaScript ke andar Stripe ya Supabase ki secret key, staging se bacha hua `noindex`, privacy policy ka na hona
- 🕸 **Sirf home page nahi, poori site padhta hai:** broken links, ek jaise titles, Google se chhupe pages, sitemap ki galtiyan
- ⚡ **Speed check karta hai:** slow server, bhaari images, page rokne wali scripts, caching, HTTP/2, aur chaaho to Google PageSpeed scores
- 📱 **Page ko asli phone ki tarah kholta hai (optional):** JavaScript errors, Core Web Vitals, tracking cookies, text contrast aur screenshot
- ♿ **Accessibility basics check karta hai:** form labels, button names, zoom, headings ka order aur contrast
- 🔁 **Pichli baar se tulna karta hai:** kya fix hua, kya naya toota, aur score kitna badla
- 📄 **Client ke liye report deta hai:** ek HTML file, jisme score hai, aur saaf list ki kya fix karna hai aur kyun
- 🧩 **Tumhare host ke hisaab se copy-paste fix:** Vercel, Netlify, Cloudflare, nginx, Apache ya LiteSpeed (Hostinger), Next.js aur Express
- 🇮🇳 **India aur Gulf ke liye ready:** DPDP privacy notice ke hints, aur Arabic / Urdu sites ke liye right-to-left (RTL) checks
- 🤖 **GitHub Actions me chalta hai** har deploy pe, zero dependencies ke saath

![Terminal me GoLive Check, ek demo site check karte hue jisme jaan-boojh ke galtiyan hain](screenshots/terminal.png)

<br>

---

<br>

## 🏁 Website check karo

### Shuru karne se pehle

Sirf **Node.js 20 ya usse naya** chahiye. Terminal me check karo:

```bash
node -v
```

> Tumhe `v20` ya usse bada number dikhna chahiye. Error aaye to [nodejs.org](https://nodejs.org) se **LTS** version install karo, phir naya Terminal kholo.

### Step 1 · Terminal kholo

- **Mac:** <kbd>Cmd</kbd> + <kbd>Space</kbd> dabao, **Terminal** likho, <kbd>Enter</kbd> dabao
- **Windows:** Start menu kholo, **PowerShell** likho, <kbd>Enter</kbd> dabao

### Step 2 · Ek command chalao

`example.com` ki jagah apni website likho:

```bash
npx github:manishjan1811/golive-check example.com
```

Pehli baar npx poochega `Ok to proceed? (y)`. <kbd>y</kbd> dabao aur <kbd>Enter</kbd>.

> Tumhe har group check hota dikhega, aur end me aisi line: **Launch score 94/100 · Almost ready**.

### Step 3 · Report kholo

Check ek file save karta hai: `golive-report-example.com.html`, usi folder me jahan command chalayi.
Us pe double-click karo, browser me khul jayegi. Ye file client ko bhej sakte ho, ya PDF print kar sakte ho.

> [!TIP]
> Launch se pehle **staging** site check karo, aur launch ke turant baad **live** site dobara. Kai galtiyan (staging ka `noindex`, sitemap me test address) sirf live domain pe dikhti hain.

<br>

---

<br>

## 📄 Report kaise samjhein

![HTML report: score, verdict aur har group ki preflight lights](screenshots/report.png)

Har problem ko teen me se ek rang milta hai:

| | Rang | Matlab | Example |
|:-:|---|---|---|
| 🔴 | **Must fix** | Ruko. Launch se pehle fix karo | JavaScript me secret key, public `.env`, live site pe `noindex` |
| 🟡 | **Should fix** | Is hafte fix karo | Content-Security-Policy nahi hai, viewport tag nahi hai, consent se pehle trackers |
| ⚪ | **Nice to have** | Chhote sudhaar | Favicon nahi, `security.txt` nahi, images bina alt text |
| 🟢 | **Passed** | Sab theek | |

- **Launch score (0 se 100):** jitne zyada checks pass, utna zyada score. Serious checks ki value zyada hai. Jab tak koi critical problem khuli hai, score **49 ya kam** rehta hai, taaki achha number kabhi leaked key ko chhupa na sake.
- **Verdict:** `Not ready yet` (must-fix baaki hain), `Almost ready` (sirf should-fix), ya `Ready to go live`.
- **Headers grade (A+ se F):** score ke paas, sirf security headers, HTTPS aur cookies ka grade. Ye 100 se shuru hota hai, har kami pe points katte hain (CSP nahi: -25, HSTS nahi: -20…) aur 90 ke upar hi chhote bonus points milte hain. HTML report me us pe mouse le jao to wajah dikhti hai; JSON me ye `headersGrade` hai.
- **Copy-paste header fix:** agar security headers missing hain, report tumhare host ke liye exact lines deta hai, jaise `vercel.json` ya `.htaccess` ka block. Usme Content-Security-Policy un files se bani hai jo tumhara page sach me load karta hai.
- **Report pe tumhara naam:** `--prepared-by "Your Agency"` lagao, upar dikhega.

<br>

---

<br>

## 🔍 Kya kya check hota hai

19 groups me 140 se zyada checks. Har check batata hai kya mila, kyun zaroori hai, aur kaise fix karein.

Pehle GoLive Check pehchanta hai ki site kis type ki hai, aur us type ke zaroori checks jod deta hai:

| Site type | Kaise pehchanta hai | Extra checks |
|---|---|---|
| 🛒 **Online shop** | WooCommerce, Shopify, Magento, cart links, payment gateways | Live site pe test payment keys, refund / shipping / terms / contact pages, Google ke liye product data |
| 📝 **CMS website** | WordPress, Joomla, Drupal, Wix, Webflow, Squarespace | Purana core version, purane plugins aur theme, dikhte usernames, `xmlrpc.php`, khula setup page |
| 🧪 **Web app** | Next.js, Vite, Angular, Supabase, Firebase, login pages | JavaScript me keys, `--deep` database rules, terms page |
| 🌐 **Website** | Baaki sab | Neeche ke saare basic checks |


| Group | Kya dekhta hai |
|---|---|
| 🔒 **HTTPS & domain** | HTTPS chalta hai, certificate valid hai aur expire nahi ho raha, purana TLS 1.0 / 1.1 band hai, `http://` se `https://` pe jaata hai, `www` aur bina-`www` dono chalte hain, page pe koi `http://` file nahi |
| 📧 **Email & domain** | SPF, DMARC aur DKIM (taaki tumhare mail spam me na jaayein aur koi nakli mail na bhej sake), CAA, domain renewal date, deleted service ki taraf point karte subdomains (subdomain takeover, lagbhag 30 services; GitHub Pages, Heroku aur Vercel jaise platforms pe, jahan ye case pe depend karta hai, andaaza lagane ki jagah "please verify" bolta hai) |
| 🛡 **Security settings** | HSTS (do baar bheja ho tab bhi), Content-Security-Policy (saari policies ek saath grade hoti hain: `unsafe-inline`, wildcards, nonces, hashes, `strict-dynamic`, `object-src`, aur `base-uri` / `form-action` tips), clickjacking, nosniff, Referrer-Policy (unsafe values fail; set na ho to sirf note, kyunki browsers ka default safe hai), Permissions-Policy (note), cookie flags (Secure, HttpOnly, sahi SameSite, bina Secure ke `SameSite=None`, `__Host-` / `__Secure-` rules, har subdomain ke saath share hone wali cookies), CORS, software versions, debug headers (Symfony profiler, ChromeLogger logs, andar ke server naam), kisi bhi error jawab me debug pages aur database error messages (MySQL, PostgreSQL, Oracle, SQL Server, Tomcat), plain `http://` pe password prompts (Basic / Digest), `security.txt`, aisa server software jise ab security fixes nahi milte (purana PHP, Apache 2.2) |
| 🔑 **Keys & code** | HTML, JavaScript aur source maps me secret keys (AWS, Stripe, OpenAI, Anthropic, Supabase `service_role` / `sb_secret_`, GitHub, Slack, SendGrid, PayPal / Braintree, Facebook aur Google OAuth tokens, Teams webhooks, private keys aur bhi), secret naam wali `VITE_` / `NEXT_PUBLIC_` settings, public source maps, development builds, `localhost` addresses, purani libraries aur OSV database se unke known CVEs (retire.js patterns se lagbhag 75 libraries unke version banner, code, address ya file hash se pehchani jaati hain: jQuery, Bootstrap, AngularJS, Vue, React, DOMPurify, axios…, aur jsDelivr, unpkg ya cdnjs ka koi bhi versioned package; sirf code se mila match "probable" likha jaata hai, aur end-of-life versions alag se batate hain), risky third-party scripts (polyfill.io aur uske saathi CDNs bootcdn, bootcss aur staticfile, bina integrity check ki CDN files) |
| 📂 **Leaked files** | 42 risky files: `.env`, `.git`, `.svn`, `.hg`, `.bzr`, `CVS`, database dumps, site backups, `wp-config.php` / Joomla / Magento config ki copies, `.htaccess`, `nginx.conf`, `Dockerfile`, logs, `phpinfo`, editor settings. Folder listings (har us folder me jahan se page files load karta hai aur unke upar wale folders me, crawler ke padhe har page pe, aur public storage bucket listings). Pages, API jawabon aur har error jawab me server ke poore paths (`/var/www/html/…`, `C:\inetpub\…`) (leaked file ke andar ke paths us file ki finding ka hissa hain) |
| 🗝 **Exposed configs & setup pages** | nuclei-templates se bane lagbhag 130 aur GET-only probes: password aur config files (`.git-credentials`, `terraform.tfstate`, `.aws/config`, `appsettings.json`…), tumhare stack ke debug pages (Spring actuators, Laravel, WordPress, GraphQL tools, Next/Vite), aur adhoore installers jinhe koi bhi poora karke admin ban sakta hai. Default me zyada se zyada 60 requests, tumhare stack ke hisaab se chuni hui (`--exposures full` sab ke liye, `off` kuch nahi) |
| 🚪 **Admin & API doors** | phpMyAdmin, Adminer, Spring Boot actuator, Laravel Telescope, debug consoles, Swagger / OpenAPI docs, GraphQL introspection, login pe redirect ke saath bheje gaye admin pages, aise addresses pe admin logins jo har bot sabse pehle try karta hai (`/admin`, `/wp-login.php`, `/api/auth/admin/login`…), GET se, public API docs me, site ke code me, ya home page ke link se milte hain (normal customer login sirf note hota hai, use bachane ki tips ke saath). Adhoore setup pages, jahan koi bhi pehla admin bana sakta hai (Ghost, Metabase, Strapi, Joomla). Default account ke saath aane wale products (Grafana, Jenkins, Tomcat Manager, MinIO, SonarQube, RabbitMQ), khula Supabase Studio aur PocketBase admin. Ye kabhi login try nahi karta |
| 🔌 **API endpoints** | Site jo APIs use karti hai unhe dhundhta hai (JavaScript me, aur `--browser` ke saath page ki asli calls), phir unke padosi naam try karta hai (`/api/config` mila to `/api/secrets`, `/api/env`, `/api/debug`…). API ke jawabon me secrets aur passwords, API aur error jawabon me password hashes (bcrypt, crypt, Argon2), khula database (database ka address uske password ke saath, ya public `config.json` jaisi database settings, page me, uski JavaScript me ya kisi API jawab me), logon ke email addresses ki lists, AI agents ke khule MCP servers, public `/metrics` aur galat CORS batata hai. Sirf GET requests (bas "Ye kya bhejta hai" wala ek MCP handshake alag hai), aur aise endpoints kabhi nahi jinke naam se lage ki wo data badalte hain (`delete`, `pay`, `spawn`, `logout`…) |
| 🧩 **CMS & plugins** | WordPress core, plugin aur theme versions (wordpress.org se compare), dikhte usernames, `xmlrpc.php`, khula setup page; Joomla, Drupal aur Magento ke version leaks |
| 💳 **Payments & policies** | Live site pe test payment keys ya sandbox (Stripe, Razorpay, PayPal, Cashfree, PhonePe, Paytm, PayU), refund / shipping / terms / contact pages, price ke saath Product data |
| 🔎 **SEO & sharing** | `noindex`, `robots.txt`, sitemap, title, description, canonical, WhatsApp / LinkedIn link preview, mobile viewport, favicon, HTML me text, h1, alt text, asli 404 page, bacha hua "Lorem ipsum", structured data |
| 🕸 **All pages** | Sitemap aur links se 25 pages tak padhta hai. Ek hi template se bane pages (blog posts, products) pehle 3-3 karke padhe jaate hain, taaki har tarah ke page ki baari aaye (safely: robots.txt maanta hai, uske Allow rules bhi, logout, delete ya add-to-cart links kabhi nahi kholta). Site ke andar aur dusri sites ke broken links, redirect se hokar jaate links, missing ya repeat titles aur descriptions, har page pe h1, sitemap me noindex pages, canonical, http:// files, alt text, sitemap ke toote addresses, aur deleted cloud storage ya sites ke links jinhe koi bhi claim kar sakta hai (broken link hijacking). Single-page apps `--browser` ke saath browser ke dikhe links se crawl hote hain |
| 🧭 **Check kitna poora hua** | Batata hai jab firewall ya bot check (Cloudflare, Akamai, Imperva, Sucuri, AWS WAF), rate limits ya timeouts beech me aaye, taaki kam problems wali list ko saaf site na samjha jaaye. Site "too many requests" bole to GoLive Check dheere hoke ek baar dobara try karta hai |
| ⚡ **Speed** | Server response time, HTML size, 300 KB se badi images, bina width / height ya lazy loading wali images, page rokne wali scripts, browser caching, HTTP/2 aur HTTP/3, font display, third-party scripts, compression, JavaScript size. `--psi` ke saath Google PageSpeed score aur Core Web Vitals |
| ♿ **Accessibility** | Zoom block na ho, form fields ke labels, buttons aur links ke naam, headings ka order; `--browser` ke saath text contrast. Jahan check karne ko kuch hai hi nahi (koi form, image ya heading nahi), wo check skip hota hai, pass nahi gina jaata |
| 📱 **Real browser** (`--browser`) | JavaScript errors, load na hone wali files, Core Web Vitals, phone pe side scroll, page weight, consent se pehle tracking cookies, phone screenshot |
| 🍪 **Privacy & consent** | Privacy policy link, consent se pehle chalne wale trackers (Google Analytics, Meta Pixel, Clarity, Hotjar…), India DPDP notice basics, privacy-friendly YouTube embeds |
| 🌐 **Language & RTL** | `lang` set hai aur text se match karta hai, Arabic, Urdu aur Hebrew ke liye `dir="rtl"`, UTF-8, `hreflang` links |

> [!NOTE]
> DPDP check tumhara privacy page padhta hai aur teen cheezein dhundhta hai jo DPDP Act aur Rules maangte hain: consent wapas kaise lein, personal data ke baare me kisse contact karein, aur Data Protection Board me complaint kaise karein. Ye duties May 2027 se lagu hongi. Ye ek hint list hai, **legal advice nahi**.

<br>

---

<br>

## 🔬 Deep check: Supabase aur Firebase

Kai naye apps browser se seedha Supabase ya Firebase use karte hain. Public key theek hai, **par sirf tab jab database rules anjaan logon ko rokein.** Ye test karne ke liye `--deep` lagao:

```bash
npx github:manishjan1811/golive-check example.com --deep
```

Ye sirf wahi public key use karta hai jo site ke apne code me mili, aur ye **read-only** hai:

| Kya check karta hai | Kaise |
|---|---|
| Tables jo koi bhi padh sakta hai (RLS off) | Supabase se rows **ginne** ko kehta hai (`HEAD` with `Prefer: count=exact`). Kabhi ek bhi row download nahi karta |
| Bina email confirm kiye sign-up | Public auth settings padhta hai |
| Storage buckets jinki list koi bhi dekh sakta hai | Zyada se zyada 1 file ki list maangta hai |
| Firebase Realtime Database aur Storage | Sirf top-level keys (`shallow=true`) aur zyada se zyada 1 file ki list |

Ye kabhi kuch likhta nahi, aur tumhare database functions kabhi call nahi karta. Table names JavaScript ke `.from("table")` calls se milte hain.

> [!IMPORTANT]
> `--deep` sirf **apne** project pe ya likhit permission ke saath chalao: ye sirf website ko nahi, database ko bhi requests bhejta hai.

### Google speed scores (optional)

`--psi` lagao to Google PageSpeed ka mobile score aur asli visitors ke Core Web Vitals (LCP, INP, CLS) bhi milenge. Google ki free shared quota aksar khatam rehti hai, isliye apni free key bana lo:

1. [Google Cloud Console](https://console.cloud.google.com/apis/library/pagespeedonline.googleapis.com) kholo aur **PageSpeed Insights API** on karo
2. **APIs & Services → Credentials → Create credentials → API key** pe jao
3. Apni key ke saath check chalao:

```bash
npx github:manishjan1811/golive-check example.com --psi-key YOUR_KEY
```

> [!NOTE]
> `--psi` ke saath page ka address Google ki PageSpeed service ko jaata hai, jo test ke liye page kholti hai. Baaki har request ki list experts section ke "Ye kya bhejta hai" me hai.

## 📱 Real browser mode

`--browser` lagao to GoLive Check home page ko headless Chrome me bhi kholta hai, phone ke size (412 × 915) me. Ye tumhare computer me pehle se maujood Chrome, Edge, Chromium ya Brave use karta hai, isliye ab bhi kuch install nahi karna. Node.js 22 ya naya chahiye.

```bash
npx github:manishjan1811/golive-check example.com --browser
```

| Kya check karta hai | Kyun zaroori hai |
|---|---|
| JavaScript errors aur load na hone wali files | Ek toota script menu, form ya checkout rok sakta hai |
| Core Web Vitals (LCP, layout shift, blocking time) | Google inhi pe rank karta hai. Google ke apne numbers ke liye `--psi` |
| Visitor ke kuch click karne se pehle lagi tracking cookies | Privacy laws (India ka DPDP, GDPR) yahi saboot dhundhte hain |
| JavaScript chalne ke baad text contrast, form labels aur button names | Kya blind, buzurg aur kam dekhne wale visitors site use kar paayenge? |
| Kya page phone pe side me scroll hota hai? | Mobile pe site tooti hui lagti hai |

Report me page ka **phone screenshot** bhi dikhta hai:

![Report ka "On a phone" hissa: page ka phone screenshot aur bagal me browser results](screenshots/phone.png)

> [!NOTE]
> Browser mode page ke scripts ek normal visitor ki tarah chalata hai, ek naye khaali Chrome profile me jo baad me delete ho jaata hai. polyfill.io (malware ke liye jaana gaya domain) ke scripts hamesha block rehte hain.

<br>

---

<br>

## 🔁 Pichli baar se tulna

Results JSON me save karo, cheezein fix karo, phir tulna karo:

```bash
npx github:manishjan1811/golive-check example.com --json before.json
# … problems fix karo …
npx github:manishjan1811/golive-check example.com --compare before.json
```

Tumhe milega **kya fix hua**, **kya naya toota** aur score kitna badla, terminal me bhi aur report ke upar bhi. Do sites ki tulna bhi kar sakte ho, jaise staging aur live: `--compare https://staging.example.com`.

<br>

---

<br>

## 🎨 Apne brand wali report

Agencies aur freelancers report pe apna naam laga ke PDF bhej sakte hain:

```bash
npx github:manishjan1811/golive-check clientsite.com --browser \
  --brand-name "Your Agency" --brand-logo logo.png --brand-color "#0a66c2" \
  --brand-url https://youragency.com --prepared-for "Client Name" \
  --no-credit --pdf client-report.pdf
```

Logo, rang aur naam report pe aate hain, aur `--pdf` Chrome se A4 PDF save karta hai.

<br>

---

<br>

## 🤖 GitHub Actions me chalao

Har deploy ke baad, ya hafte me ek baar, site check karo. Ye file `.github/workflows/golive.yml` naam se save karo:

```yaml
name: GoLive Check
on:
  workflow_dispatch:
  schedule:
    - cron: '0 3 * * 1' # har Monday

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

Job summary me score aur must-fix list dikhti hai, aur har problem ek annotation ban ke aati hai.

| Input | Default | Kya karta hai |
|---|---|---|
| `url` | (zaroori) | Kaunsi website check karni hai |
| `fail-on` | `high` | Is level ya usse bure pe job fail karo: `critical`, `high`, `medium`, `low` ya `none` |
| `deep` | `false` | Supabase / Firebase deep check bhi chalao |
| `report` | `golive-report.html` | HTML report kahan save ho |
| `pages` | `25` | Kitne pages padhne hain (`0` = sirf home page) |
| `browser` | `false` | Real browser checks bhi chalao (GitHub ke Ubuntu runners pe Chrome hota hai) |
| `json` | | Saare results JSON me bhi save karo (agli baar tulna ke liye rakho) |
| `compare` | | Tulna ke liye pichli JSON report |
| `prepared-for` | | Report pe client ka naam |
| `prepared-by` | | Report pe dikhne wala naam |
| `rules-file` | | Rules file: check ko ignore karo, us pe kabhi fail mat karo, ya hamesha fail karo (neeche dekho) |

Outputs: `score`, `verdict` (`ready`, `almost` ya `not-ready`), `must-fix`, `should-fix` aur `report`. PageSpeed scores ke liye repository secret `PAGESPEED_API_KEY` banao aur step me `env: PAGESPEED_API_KEY: ${{ secrets.PAGESPEED_API_KEY }}` do.

### Rules file: ignore, warn ya hamesha fail

Kuch results jaane-maane risk hote hain, ya is pipeline ka kaam nahi. Repo me ek rules file rakho (har line pe ek rule, **tab** se alag, reason zaroori hai) aur Action me `rules-file:` ya command line pe `--rules` se do:

```text
# golive-rules.tsv
security.permissions	IGNORE	(hum camera, microphone ya location use nahi karte)
seo.*	WARN	(SEO marketing team dekhti hai)
code.secret.*	FAIL	(leaked key pe deploy hamesha rukna chahiye)
security.hsts	IGNORE	(sirf staging, production pe hai)	^https://staging\.
```

- `IGNORE`: score aur `fail-on` se bahar, lekin har report me **Ignored** ke neeche tumhare reason ke saath dikhta hai.
- `WARN`: normal dikhta hai, lekin job kabhi fail nahi karta.
- `FAIL`: ye check fail hua to job hamesha fail, `fail-on` kuch bhi ho.
- `*` kuch bhi match karta hai (`security.*`). Check ids JSON report me hain. Exact id wildcard se jeet-ta hai.
- Optional 4th column site address ka regex hai, taaki ek hi file staging aur production dono ke kaam aaye.
- File me galti ho to run line number ke saath, kuch bhi check karne se pehle, ruk jaata hai.

<br>

---

<br>

## 🧯 Problems aur unke fix

<details>
<summary><b>"npx: command not found" ya "node: command not found"</b></summary>
<br>

Node.js install nahi hai, ya Terminal install se pehle ka khula hai.
[nodejs.org](https://nodejs.org) se **LTS** version install karo, Terminal band karke naya kholo, aur dobara try karo.

</details>

<details>
<summary><b>"Could not open … certificate"</b></summary>
<br>

Site ka SSL certificate toota hua hai, isliye browsers bhi use block karte hain. Pehle certificate theek karo.
Baaki results phir bhi dekhne hain to `--insecure` lagao.

</details>

<details>
<summary><b>"Could not open … timed out" ya site check ko block karti hai</b></summary>
<br>

Kuch firewalls (jaise Cloudflare ka challenge page) automated tools ko rok dete hain.
Zyada time limit ke saath dobara try karo: `--timeout 30`. Agar site tumhari hai, to thodi der ke liye firewall me check ko allow karo.

</details>

<details>
<summary><b>Meri site single-page app hai (React, Vite) aur "Text in the HTML" fail hota hai</b></summary>
<br>

Ye finding sahi hai: pehle HTML me lagbhag koi text nahi hota, isliye link previews aur kai search tools ko khaali page dikhta hai.
Fix ke liye pages pre-render karo (Next.js, Astro, ya Vite ka pre-render plugin).

</details>

<details>
<summary><b>Login ke peeche wale pages check nahi hote</b></summary>
<br>

Sahi. GoLive Check public home page, uski JavaScript aur common files ki list padhta hai. Ye login nahi karta, forms nahi bharta, aur koi attack nahi karta.
Saaf report ka matlab ye nahi ki site me koi security bug nahi: login, payments aur APIs ke liye proper penetration test chahiye.

</details>

<details>
<summary><b>Maine abhi DNS record (SPF, DMARC) joda, phir bhi missing dikhata hai</b></summary>
<br>

GoLive Check public DNS (1.1.1.1 aur 8.8.8.8) se poochta hai, isliye naya record aksar ek minute me dikh jaata hai.
Record ka naam ekdam sahi hai ya nahi check karo (Cloudflare pe `_dmarc`, `_dmarc.yourdomain.com` nahi), aur kuch minute baad dobara chalao.

</details>

<details>
<summary><b>Check me bahut time lagta hai</b></summary>
<br>

Ye 25 pages tak padhta hai aur har link check karta hai. Jaldi check ke liye `--pages 5` lagao, ya sirf home page ke liye `--pages 0`.

</details>

<details>
<summary><b>Terminal me rang ajeeb dikhte hain</b></summary>
<br>

`--no-color` lagao.

</details>

<br>

---

<br>

## 🧑‍💻 Experts ke liye

```text
golive-check <website> [options]

Checks
  --deep                 Code me mile Supabase / Firebase rules bhi test karo (read-only)
  --browser              Page ko headless Chrome me phone ki tarah bhi kholo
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

**Exit codes:** `0` `--fail-on` level pe kuch nahi mila, `1` problems mili, `2` chal nahi paaya.

**Ye kya bhejta hai:** lagbhag sab kuch GET ya HEAD request hai. POST requests sirf ye hain: `/mcp` aur `/api/mcp` pe ek MCP handshake (`initialize`, koi tool call nahi), zyada se zyada 5 GraphQL addresses pe ek read-only schema sawaal (pehle GET se, aur POST sirf tab jab server GET mana kar de), aur mili hui libraries ki list osv.dev ko. Ye kabhi login nahi karta aur kabhi attack payload nahi bhejta. Baaki: 25 tak page loads (`--pages`), site ki API paths aur unke padosi naamon pe lagbhag 30 GET requests, `--browser` ke saath Chrome me ek poora page load (page ki apni third-party scripts samet), mili hui JavaScript libraries ke naam aur versions osv.dev ko, links kahan jaate hain ye dekhne ke liye HEAD requests (dusri sites pe zyada se zyada 30), site ki apni JavaScript (lazy chunks bhi, `--max-js` tak), known files, folders, login aur admin pages ke liye lagbhag 90 chhoti requests, exposures pack ke liye 60 tak aur (`--exposures full`: lagbhag 180, `off`: kuch nahi), email records ke liye DNS lookups (1.1.1.1 aur 8.8.8.8 se, taaki abhi joda record turant dikhe), rdap.org pe ek renewal-date lookup, WordPress sites ke liye api.wordpress.org pe version lookups, aur agar maango to deep-check requests. Har output me secrets hamesha chhupe rehte hain (`sk_live_DE…0000`).

**Clone karke chalao:**

```bash
git clone https://github.com/manishjan1811/golive-check.git
cd golive-check
node bin/golive-check.js example.com
npm test                       # 128 tests, kuch install nahi karna
node demo/server.js bad 4400   # galtiyon se bhara local web app, safely try karne ke liye
node demo/server.js shop 4401  # galtiyon se bhari local WordPress shop
```

<br>

---

<br>

## 🤝 Related tools

| | Project | Kya karta hai |
|:-:|---|---|
| 🐞 | **[Bugbro](https://github.com/manishjan1811/Bugbro)** | Website me common security problems dhundhta hai, ek simple web page ke saath jo har command dikhata hai |
| 🧰 | **[Vaptools](https://github.com/manishjan1811/Vaptools)** | 49 web-pentest tools ek command se install karta hai |
| 📚 | **[VAPT_Notes](https://manishjan1811.github.io/vapt-notes/)** | Har finding ka matlab seekho, test steps aur fix ke saath. GoLive Check report se iske links deta hai |

Agar GoLive Check ne tumhara launch bachaya, to ek ⭐ dusron ko ise dhundhne me madad karta hai.

<br>

---

<br>

<p align="center">
  Banaya <b>Manish Jangra</b> ne, VAPT analyst (CEH, CRTA) aur full-stack developer.
  <br>
  Web, API aur network penetration testing, aur full-stack projects ke liye available: <a href="https://manishjangra.life">manishjangra.life</a>
  <br><br>
  Released under the <a href="LICENSE">MIT License</a>. Kuch detection patterns OWASP ZAP, nuclei-templates aur retire.js se liye gaye hain: <a href="THIRD_PARTY_NOTICES.md">THIRD_PARTY_NOTICES.md</a> dekho
</p>
