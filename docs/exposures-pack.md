# Exposures pack

The exposures pack adds about 130 more "is this file or page open?" probes to GoLive Check: config and password files, backups and logs, debug pages and unfinished installers. It runs as its own group, `exposures`, right after `doors`.

The probes come from [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) (MIT, ProjectDiscovery). A build script converts a hand-picked list of templates into `data/exposures.json`. GoLive writes the names and the "why" and "fix" text itself. See `data/NOTICE-nuclei-templates.md` for the licence.

## How to run it

```
golive-check example.com                     # default: at most 60 extra GET requests
golive-check example.com --exposures full    # every probe (about 180 requests)
golive-check example.com --exposures off     # skip the pack
golive-check example.com --only exposures    # run only this group
```

The pack sends only GET requests, and only to the site being checked. It never follows a redirect to another site.

## Tiers

| Tier | What | When it runs (default mode) |
| --- | --- | --- |
| A | Generic leaks: `.git-credentials`, `.netrc`, `.my.cnf`, `.pgpass`, `.s3cfg`, `.aws/config`, `.docker/config.json`, `config/database.yml`, `settings.xml`, `.pypirc`, `.terraformrc`, `schema.prisma`, `serverless.yml`, CI files, `appsettings.json`, FTP settings, more `.env` names, private keys, MCP / AI tool settings, `terraform.tfstate`, SQL dumps, logs, OPcache status | Always (about 38 requests) |
| B | Stack-specific: Spring Boot actuators, Laravel (Ignition, Horizon, Debugbar, Clockwork, Passport keys), Next.js / Vite config, GraphQL test pages, WordPress extras (config copies, backups, plugin logs) | Only when GoLive sees that stack |
| C | Unfinished installers (Joomla, Drupal, Magento, PrestaShop, Moodle, phpBB, TYPO3, Craft, Shopware, Mautic, Concrete, Ghost, Metabase, Umbraco, Gogs, Gitea, Matomo, Nextcloud, ownCloud, Strapi, Wiki.js, Flarum…). Level: critical | When the site's runtime (PHP, Node.js, Java, ASP.NET…) matches, or when the runtime is unknown and the host is not static hosting |

Some probes have `"full": true` and run only with `--exposures full`. Probes that read the home page (Gitea, Matomo, Nextcloud…) cost no request, so they always run.

**How the stack is found.** GoLive uses what it already collected: the CMS / shop / framework detection, the `Server` and `X-Powered-By` headers, cookie names (`laravel_session`, `JSESSIONID`, `PHPSESSID`, `csrftoken`, `ASP.NET_SessionId`…), the 404 page (Spring's "Whitelabel Error Page"), `.php` / `.aspx` links, the site's JavaScript, and the `doors.graphql` result. Any Java sign also counts as Spring Boot.

**Budget.** Tier A goes first, then B, then C, until 60 requests. Probes that ask for the same address share one request. Same-site redirects followed by a few installer probes (at most 3 hops) are not counted.

## Guarding against false alarms

On top of each template's own matchers (positive and negative, all required), a hit must pass all of these:

1. The status matches the template (200 when the template does not say).
2. The answer is not empty and is not a firewall or bot-check page.
3. It is not the site's 404 page or home page. GoLive compares it with `ctx.notFound` (the random missing page that `seo.404` uses) and with the home page, after removing the requested address (word overlap of 85% or more counts as the same page).
4. For a file (`.yml`, `.env`, `.sql`, a dotfile…) the answer must not be an HTML page. For `.json` it must start with `{` or `[`.
5. The requested address is cut out of the body before matching, so "/_debugbar/open was not found" cannot match "debugbar".
6. A regex runs only when the plain text it needs (for example `:5432:`) is on the page. JavaScript regexes can be slow on big pages; Go's cannot.

Results: one `fail` per category that has findings (`exposures.configs`, `exposures.backups`, `exposures.debug`, `exposures.installers`) with GoLive's why / fix text and a learn link where a vapt-notes page fits. Evidence shows the address, the status, the size and the template words that matched. Matched text from a regex is masked (`password=***`), so no secret is printed. When nothing is open there is one `pass` line, `exposures.probes`.

## Rebuilding the data

```
git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates /tmp/nt
node scripts/build-exposures.mjs --templates /tmp/nt --tag v10.x.y
node scripts/build-exposures.mjs --templates /tmp/nt --survey http/exposures   # what converts, and why not
```

- `scripts/exposures-allowlist.json` decides what goes in. Each entry has the template path (`src`), tier, category, level, stack, our own `name`, `why` and `fix`, and optionally `paths` (a subset of the template's paths), `fullPaths` (more paths, for `--exposures full` only), `home` (the template reads the home page) or `at` (the template reads whatever address it gets; we point it at, say, `/graphql`).
- The build fails if an allowlisted template is missing from the clone. It records the templates' tag and commit in the JSON header, and skips any path that `files.js` or `doors.js` on `main` already probes (run it again after those files change).
- Templates are read as data only. `scripts/yaml-lite.mjs` is a strict YAML reader for the shapes the templates use; it refuses anything else. On 4,479 templates its output was identical to Ruby's YAML parser.

**What gets dropped.** A template is dropped, with the reason printed, if it needs anything beyond one passive GET: `flow`, more than one step, POST or a body, credentials or custom headers, payloads (except one plain list of paths), interactsh / headless / javascript protocols, path tricks (`;/`, `..`, `%c0`, `%2e`, `//`…), template variables in the path, DSL outside a tiny whitelist (`status_code ==`, `contains`, `contains_all`, `contains_any`, `regex`, `tolower`, `&&`, `||`, `!`), Go-only regex syntax, regexes that could be slow in JavaScript, or matchers that check only the status or headers. In `http/exposures` (715 templates) 411 convert. Of the 304 dropped, 234 only read the home page (199 of them are token rules that `code.js` already covers), 23 use other DSL, 18 use `flow`, 9 use path tricks or variables, 7 send custom headers, and the rest are multi-step, POST, payload, regex or weak-matcher cases.

Go → JavaScript regex: leading `(?i)`, `(?m)`, `(?s)` become flags, `(?P<name>` becomes `(?<name>`. Anything else Go-specific drops the template.

## Notes for merging

- `package.json` `files` does not list `data/` yet. Add `"data"` there before publishing to npm, or the group shows "Could not read data/exposures.json" (it skips, it does not crash).
- `src/scan.js` gets one line that registers the module. `src/cli.js` gets the `--exposures` option.
- Known gaps: newer GraphiQL pages (`<title>GraphiQL</title>` with `graphiql/main.js`) do not match the template's words. Django debug pages are not in the pack because `security.debug` already reports them from the 404 page.
