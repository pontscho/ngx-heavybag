---
name: threat-intel-sources
type: reference
status: active
title: External Threat-Intel Sources for Header-Attack Fixtures
description: Catalogue of external, machine-readable threat-intel feeds used to source the WAF header-attack fixtures.
sources:
  - modules/ngx_http_heavybag/lists/scanner-ua.list
  - modules/ngx_http_heavybag/lists/bot.list
  - modules/ngx_http_heavybag/lists/referer.list
  - modules/ngx_http_heavybag/lists/ai-crawler.list
  - modules/ngx_http_heavybag/lists/crawler.list
  - modules/ngx_http_heavybag/lists/scanners.list
  - modules/ngx_http_heavybag/lists/ja4.list
  - modules/ngx_http_heavybag/lists/verified-crawler.list
  - modules/ngx_http_heavybag/tools/regen-ja4-list.py
  - modules/ngx_http_heavybag/tools/ja4-curated.csv
  - modules/ngx_http_heavybag/tools/regen-verified-crawler.py
  - modules/ngx_http_heavybag/src/heavybag_match.c:ngx_http_heavybag_verified_bot_compile
  - cmake/Versions.cmake
verified:
  commit: 093c723
  date: 2026-12-07
links:
  - threat-model
  - honeypot-B-plan
  - build-matrix
  - verified-crawler-geo-exemption
  - data-file-updates
  - signature-review
---
# External Threat-Intel Sources for Header-Attack Fixtures

**Status:** living catalogue · **Audience:** WAF rule authors + fixture builders
**Provenance:** deep-research sweep 2026-06-15 (5 angles, 23 sources fetched, 108
claims extracted, 25 adversarially verified 3-0, 0 refuted). This file is the
source catalogue for the honeypot program's **header dimension**
([`docs/threat-model.md`](threat-model.md) §6, work-streams B and C).

> **Why this exists.** Our corpus (`ngxlogs/access.log`) is the empirical basis
> for *path*-signature tuning, but the nginx combined log only records
> `User-Agent` and `Referer` — it has **no Cookie, Host, X-Forwarded-For, or
> other request headers**. The header attack surface is at least as rich as path
> traversal, so the header-attack fixture must be sourced from external,
> maintained, machine-readable threat-intel — catalogued here.

---

## 0. How this maps to the heavybag module

The module already matches on:
`User-Agent` (`scanner-ua.list` / `bot.list`), `Referer` signatures, `Cookie`
signatures, query-arg signatures, and CIDR-based **fake-bot** verification
(directives `waf_scanner_ua_list` / `waf_bot_list` / `waf_referer_list` /
`waf_cookie_list` / `waf_args_list` in
`modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c`; the fake-bot CIDR
table `modules/ngx_http_heavybag/src/heavybag_match.c:ngx_http_heavybag_verified_bot_compile`).
The same per-class CIDR lists also gate the verified-crawler exemption from
`waf_geo_whitelist` (`waf_geo_whitelist_verified_bot`, §7.2 and
[[verified-crawler-geo-exemption]]).

Two classes of source follow:
- **§1 — feeds existing matchers** (UA / fake-bot / referer): direct TP fixture.
- **§2 — covers current GAPS** (Host, X-Forwarded-For/forwarding, CRLF, cache
  poisoning, smuggling): these first serve **gap-discovery** — replaying them in
  `detect` mode shows today's ~0% coverage and yields new rule candidates for the
  §6/A gap-analysis loop.

---

## 1. Sources that feed EXISTING matchers (UA / fake-bot / referer)

| Source | Harvestable artifact | Format / licence | Size | Feeds | Caveat |
|---|---|---|---|---|---|
| **SecLists** `Fuzzing/User-Agents/UserAgents.fuzz.txt` | scanner + spoof + harvester UAs | plain-text, 1/line, MIT | ~2,454 (large) | `scanner-ua.list`, `bot.list`, fake-bot fixture | uncurated: HTML-entity junk lines + stale entries → sanitize |
| **OWASP CRS** `regex-assembly/913100.ra` (rule 913100, `REQUEST-913-SCANNER-DETECTION.conf`); until 2026-11-17 `rules/scanners-user-agents.data` | curated scanner-UA substrings (nikto, sqlmap, arachni, Hydra…) | regex-assembly source (the deleted `.data` file was `@pmFromFile`, 1 substring/line), Apache-2.0 | curated | `scanner-ua.list` | CRS deleted the `.data` file in f9723321, see §7.4; strip comment lines |
| **monperrus/crawler-user-agents** `crawler-user-agents.json` | legit-crawler regex `pattern` + `instances` | JSON, MIT | curated | **fake-bot reference** (pair with CIDR check) | catalogues *legitimate* crawlers — not a blocklist |
| **JayBizzle/Crawler-Detect** `raw/Crawlers.txt` (+ `.json`, `.php`) | crawler-UA regexes (`^Nuclei`, `Acunetix`, `ApacheBench`…) | regex/line, MIT, **v1.4.0 2026-06-11** (very active) | thousands | regex UA matcher | matches UA *and* `From:`; includes legit bots |
| **mitchellkrogza/nginx-ultimate-bad-bot-blocker** `_generator_lists/` | `bad-user-agents.list` (~690), `fake-googlebots.list` (~218), `bad-referrers.list` (~7,100) | plain-text for nginx `map`/`geo`, active (PRs → Nov 2025) | large | UA sig + **Referer sig** + fake-Googlebot | counts drift — re-pull live; magnitudes approximate |
| **omrilotan/isbot** | `list` (string[]) / `getPattern()`; README names 5 upstream UA feeds | TS/Node, Unlicense | curated | UA matcher seed + upstream index | good+bad bots broadly, not scanner-specific |

---

## 2. Sources for the GAP areas (Host / XFF / CRLF / cache / smuggling)

| Source | Harvestable artifact | What it gives | Critical limit |
|---|---|---|---|
| **OWASP CRS** `rules/REQUEST-921-PROTOCOL-ATTACK.conf` | **921140** `@rx [\n\r]` on `REQUEST_HEADERS_NAMES\|REQUEST_HEADERS` (phase 1, CRITICAL) — a **true header-level CRLF matcher**; **921160** header-name watchlist (host, forwarded-, via, x-forwarded-*, originating-IP, cookie/set-cookie); **921110** smuggling heuristic | the one directly reusable header matcher (921140) + the header-name list | 921160 / 921110 actually inspect **ARGS/body**, not transport headers; 921110 is a *signature*, not CL.TE/TE.CL parsing |
| **Nuclei templates** `helpers/payloads/request-headers.txt` | ~110 forwarding/IP header **names**: X-Forwarded-For, X-Real-IP, True-Client-IP, CF-Connecting-IP, X-Originating-IP… | the forwarding-header name set | names only — not bypass *values* |
| **FuzzDB** `attack/http-protocol/{crlf-injection,http-header-cache-poison}.txt` | CRLF + cache-poison payloads (e.g. `%0d%0aContent-Type:%20text/html;charset=UTF-7%0d%0a`) | line-oriented header payloads | mature/low-activity; header-thin, body-biased |
| **PortSwigger research** (J. Kettle): *Practical Web Cache Poisoning*, *Web Cache Entanglement*, *Gotta Cache 'em All* | unkeyed-header payloads: `X-Forwarded-Host: a.\"><script>…`, `X-Forwarded-Scheme`, `X-Host`, `X-Original-URL`, `X-Rewrite-URL`, Origin; "fat GET" | concrete cache-poison payloads + the unkeyed-header taxonomy | prose, not a downloadable wordlist — extract by hand |
| **PortSwigger** Host-header / request-smuggling labs + MDN `X-Forwarded-For` | Host-injection (reset-poisoning, routing SSRF), TE.CL/CL.TE lab payloads | taxonomy + reference payloads | smuggling is a parser-layer concern (see §3) |

---

## 3. Three load-bearing truths

1. **Request smuggling is NOT a regex-WAF job.** CRS 921110 only matches a
   smuggling-*shaped string* in ARGS/body; genuine CL.TE/TE.CL/TE.TE frame
   desync is resolved at the reverse-proxy/parser layer. Treat smuggling like the
   §4 parser-junk class: **document as out-of-scope** for the HTTP-phase WAF; the
   CRS rules feed a "smuggling-shaped" fixture, not real desync detection.
2. **Fake-bot lives or dies on the CIDR check.** Sending a `Googlebot` UA is
   *benign*; the attack is sending it from a **non-Google IP**. UA lists are only
   half the fake-bot fixture — the other half is the source IP.
3. **The UA lists are noisy.** They mix legitimate crawlers, stale entries, and a
   few junk lines, and do **not** pre-classify fake-bot-reference vs
   malicious-scanner. Self-categorize + sanitize before feeding the matchers.

---

## 4. Open data gaps (no ready machine-readable source found)

- **Cookie injection / SQLi-in-cookie payloads** as a header fixture — FuzzDB SQLi
  lists and CRS cookie rules exist but were not confirmed cookie-header-targeted.
  (We already have a synthetic Cookie fixture; extend it from FuzzDB SQLi.)
- **X-Forwarded-For / X-Real-IP ACL-bypass VALUES** (`127.0.0.1`, internal CIDRs,
  multi-value XFF chains) — Nuclei supplies header *names*, not bypass values.
  Assemble a small values fixture by hand.
- **Transfer-Encoding / Content-Type / Accept obfuscation** — no dedicated list
  beyond the CRS 921110 method-shape heuristic.

---

## 5. Shortlist — best sources to build the header fixture from

1. **OWASP CRS** `regex-assembly/913100.ra` (formerly `scanners-user-agents.data`, deleted upstream 2026-11-17) — curated scanner-UA substrings for `scanner-ua.list`.
2. **SecLists** `UserAgents.fuzz.txt` — broad UA corpus for scanner + fake-bot (sanitize).
3. **monperrus/crawler-user-agents.json** — fake-bot reference regexes (pair with CIDR).
4. **nginx-ultimate-bad-bot-blocker** `_generator_lists/` — UA + **bad-referrers** + fake-googlebots.
5. **OWASP CRS** `REQUEST-921-PROTOCOL-ATTACK.conf` (921140) — the one true header-level CRLF matcher + header-name watchlist.
6. **Nuclei** `helpers/payloads/request-headers.txt` — forwarding/IP header name set (XFF gap).
7. **FuzzDB** `attack/http-protocol/` — CRLF + cache-poison payloads.
8. **PortSwigger** cache-poisoning research — unkeyed-header payloads (hand-extract).

---

## 6. Source URLs

- SecLists: https://github.com/danielmiessler/SecLists/tree/master/Fuzzing/User-Agents
- OWASP CRS: https://github.com/coreruleset/coreruleset/tree/main/rules
- FuzzDB: https://github.com/fuzzdb-project/fuzzdb
- Nuclei templates: https://github.com/projectdiscovery/nuclei-templates
- monperrus/crawler-user-agents: https://github.com/monperrus/crawler-user-agents
- JayBizzle/Crawler-Detect: https://github.com/JayBizzle/Crawler-Detect
- nginx-ultimate-bad-bot-blocker: https://github.com/mitchellkrogza/nginx-ultimate-bad-bot-blocker
- omrilotan/isbot: https://github.com/omrilotan/isbot
- PayloadsAllTheThings (CRLF): https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/CRLF%20Injection
- PortSwigger: https://portswigger.net/research/practical-web-cache-poisoning · https://portswigger.net/research/web-cache-entanglement · https://portswigger.net/web-security/host-header/exploiting

---

## 7. 2026-11-04 refresh (upstream sync + live-log mining)

On 2026-11-04 the classifier lists were extended twice. A `2026-11 upstream
sync` section, fed by the upstream facts below, landed in
`modules/ngx_http_heavybag/lists/ai-crawler.list` (ai.robots.txt),
`modules/ngx_http_heavybag/lists/crawler.list` (monperrus),
`modules/ngx_http_heavybag/lists/scanner-ua.list` (OWASP CRS + device-detector
Security Checker), `modules/ngx_http_heavybag/lists/scanners.list` (CRS
restricted files, dev-tool dotfiles) and `modules/ngx_http_heavybag/lists/args.list`
(WordPress REST batch probe). A `2026-11 live-log mining (2026-06..11)`
section, fed by the live-log pass in [[threat-model]] §8, landed in
ai-crawler, crawler, bot, scanner-ua and scanners. `bot.list` received only the
live-log section and `args.list` only the upstream one. The next pass, the
2026-12 upstream sync, is in §7.4.

Current entries per list (non-blank, non-comment lines):

<!-- BEGIN MEASURED: heavybag-list-entry-counts -->
| list | entries |
|---|---:|
| `ai-crawler.list` | 201 |
| `crawler.list` | 58 |
| `bot.list` | 104 |
| `scanner-ua.list` | 152 |
| `scanners.list` | 281 |
| `args.list` | 7 |
| `cookie.list` | 3 |
| `referer.list` | 3 |
| `ja4.list` | 987 |
| `verified-crawler.list` | 3 |
| `verified-crawler-local.list` | 2 |
<!-- END MEASURED: e428b71e2fe5 -->

### 7.1 Upstream state, researched 2026-11-04

**Researched on 2026-11-04, not code-verified.** The "previous" CRS and
monperrus counts are the size of the raw pulls still committed as
`modules/ngx_http_heavybag/tests/corpus/fixtures/raw/crs-scanners-user-agents.data`
and `modules/ngx_http_heavybag/tests/corpus/fixtures/raw/crawler-user-agents.json`
(checked against those files on 2026-11-04). Those raw pulls were **not**
refreshed, so `modules/ngx_http_heavybag/tools/build-header-fixtures.pl` still
builds the header fixtures from the older data.

| Source | Previous sync → 2026-11-04 | Note |
|---|---|---|
| ai.robots.txt `robots.json` | 151 → 202 entries | feeds ai-crawler.list; generic tokens (Codex, Cursor, Dot, …) deliberately skipped, see the list's section comment |
| monperrus/crawler-user-agents | 1498 → 1505 entries | feeds crawler.list |
| OWASP CRS `rules/scanners-user-agents.data` | 241 → 248 lines | CRS **v4.30.0** (2026-10-02); feeds scanner-ua.list |
| Niicolaa/ja4db-export | **frozen**: last data 2026-05-15 | its README (2026-08-04) says JA4DB is no longer open source |
| FoxIO-LLC/ja4 `ja4plus-mapping.csv` | unchanged since 2025-09 | |

**`ja4.list` is not refreshable from its documented sources.** Its generator,
`modules/ngx_http_heavybag/tools/regen-ja4-list.py`, ingests the Niicolaa export
plus the FoxIO mapping. The export is frozen and the mapping has not moved, so a
re-run reproduces the existing table at best. A new JA4 source is an open data
gap (§4). The generator's docstring and the generated `ja4.list` header both
record that the export is frozen since 2026-05-15
(`modules/ngx_http_heavybag/tools/regen-ja4-list.py`,
`modules/ngx_http_heavybag/lists/ja4.list`). Since 2026-12 the generator also
reads a committed curated input for browser releases newer than the export;
see §7.4.

### 7.2 Verified-crawler IP-range endpoints (fake-bot CIDR half)

The fake-bot check and the geo-whitelist exemption
([[verified-crawler-geo-exemption]]) both match a `crawler` / `ai-crawler`
request's client IP against a CIDR list loaded by `waf_verified_bot`
(`modules/ngx_http_heavybag/src/heavybag_match.c:ngx_http_heavybag_verified_bot_compile`).
The module never parses JSON; the list is produced offline from the operators'
published JSON ranges by
`modules/ngx_http_heavybag/tools/regen-verified-crawler.py`. The generator
fetches Google's `common-crawlers.json` by default. `--source NAME` selects
named presets from a reviewed table, each pinned to its own host, and two
groups select a whole class: `crawler` and `ai_crawler`, one output file per
class, with the class named in the generated header
(`modules/ngx_http_heavybag/tools/regen-verified-crawler.py:PRESETS`,
`modules/ngx_http_heavybag/tools/regen-verified-crawler.py:GROUPS`,
`modules/ngx_http_heavybag/tools/regen-verified-crawler.py:main`). Other
operators' files still go through `--url` plus `--allow-host`, or offline
`--input` files. The operator procedure is in [[data-file-updates]]. The
`modules/ngx_http_heavybag/lists/verified-crawler.list` header names the
generator and keeps the note on Google's 2026-03-31 rename from
`googlebot.json`. The committed list stays a documentation-range test fixture.

Endpoints confirmed live on 2026-11-04 (researched, not code-verified):

| Operator | Endpoint(s) | Note |
|---|---|---|
| Google | https://developers.google.com/static/crawling/ipranges/common-crawlers.json, plus `special-crawlers.json` and `user-triggered-fetchers.json` under the same path | the ranges moved on 2026-03-31; `googlebot.json` was renamed to `common-crawlers.json` |
| OpenAI | https://openai.com/gptbot.json, https://openai.com/searchbot.json, https://openai.com/chatgpt-user.json | |
| Perplexity | https://www.perplexity.ai/perplexitybot.json, https://www.perplexity.ai/perplexity-user.json | |
| Apple | https://search.developer.apple.com/applebot.json | |
| Anthropic | https://claude.com/crawling/bots.json | one shared file for the Anthropic crawlers; Claude-Agent's egress ranges were later published separately as a SAIL file (see below) |
| Microsoft (Bing) | https://www.bing.com/toolbox/bingbot.json | |
| DuckDuckGo | https://duckduckgo.com/duckduckbot.json | |
| Mistral | `mistral.ai/mistralai-user-ips.json` | |

The generator's preset table (2026-12) is the code-verified successor of this
research table. It covers every endpoint above except Google's
`user-triggered-fetchers.json`, and adds Google's `special-crawlers.json`,
OpenAI's `adsbot.json`, DuckDuckGo's `duckassistbot.json`, Seznam, Common
Crawl's `ccbot.json`, Mistral's index-bot file and, as the `ai_crawler` preset
`google-agent`, Google-Agent's `user-triggered-agents.json` (Google-owned
ranges, a file separate from the user-triggered fetchers). Anthropic's
Claude-Agent also has its own range preset, the `ai_crawler` preset
`claude-agent`: the egress addresses come from Anthropic's SAIL file at
`claude.com/.well-known/sail`, a separate file on the same host as the
`anthropic` preset's `bots.json`. It is the one non-JSON source. A
fail-closed stdlib parser accepts only the TOML subset SAIL uses, requires a
`draft-kelley-webbotauth-sail-` schema and takes the prefixes of every
`[[prefix_sets]]` table, bare addresses as /32 or /128. Each prefix goes
through the same checks as the JSON sources
(`modules/ngx_http_heavybag/tools/regen-verified-crawler.py:parse_sail`,
`modules/ngx_http_heavybag/tools/regen-verified-crawler.py:parse_sail_toml`,
`modules/ngx_http_heavybag/tools/regen-verified-crawler.py:check_prefix`).
`--list-sources` prints the current table
(`modules/ngx_http_heavybag/tools/regen-verified-crawler.py:PRESETS`). Left
out on purpose, with the reasons in the comment above that table:

- **Google user-triggered fetchers.** Their ranges reverse-resolve into the App
  Engine tenant zone, so any App Engine tenant can fetch from them with any
  UA. Being in range does not prove the request is Google's, the same
  shared-tenant argument that makes the module refuse such zones as rDNS
  suffixes ([[verified-crawler-geo-exemption]]). The
  `user-triggered-fetchers-google.json` variant waits for an operator
  decision: Google does not say which products it covers, and if it includes
  Apps Script or App Engine user code, a preset would let such code pass the
  `ai_crawler` fake-bot check.
- **Amazon (Amazonbot).** The addresses are published as bare IPs in an HTML
  page, not as a machine-readable prefix file.
- **Meta (including HatchFeed), Bytespider, xAI.** No range file is
  published at all.

`Mediapartners-Google` is classified as a crawler UA since 2026-12
(`modules/ngx_http_heavybag/lists/crawler.list`); its ranges are in
`special-crawlers.json`, so the `google-special` preset is what verifies it.

**Fake-bot hardening needed no extra work under a narrow whitelist (researched
2026-11-04, not code-verified).** On the live edge no claimed-bot request
reached the upstream with a 200, and about 99% of claimed-bot traffic came from
the wrong ASN, almost all of it one GCP fleet (AS396982) rotating its UA
([[threat-model]] §8). Under a narrow `waf_geo_whitelist` that
traffic is already refused by the reputation stage, which runs before the
fake-bot stage
(`modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_preaccess_handler`).
So a per-operator fetcher for every endpoint above was judged not worth
building for fake-bot purposes. Revisit that if the whitelist is relaxed.

**What changed later: verified crawlers through the whitelist.** The
whitelist also hides the site from the crawlers an operator wants to be
indexed by. `waf_geo_whitelist_verified_bot` now lifts only the
`geo_whitelist` verdict for a crawler UA whose IP is in its class's
`waf_verified_bot` list. As a fallback, it also lifts it for an IP that passes
forward-confirmed reverse DNS against `waf_verified_bot_rdns` suffixes
(`modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_preaccess_handler`).
The generator above was added for that; its `crawler` and `ai_crawler` groups
cover the reviewed endpoints, and anything else needs `--url`/`--allow-host`.
The rationale lives in [[verified-crawler-geo-exemption]]: CIDR lists are primary,
rDNS is a fallback only, ASN-only exemption is rejected because Google's
AS15169 also carries Google Cloud tenants, and shared-tenant zones such as
`googleusercontent.com` are refused as rDNS suffixes. The rotating-UA cloud
fleet above verifies neither way and keeps its 404.

### 7.3 Geo DB

`geodb/location.db` (gitignored, downloaded) was refreshed from upstream on
2026-11-04: upstream Last-Modified 2026-10-28, 40,138,763 bytes. The previous
copy (2026-06-12, 63,517,012 bytes) is kept as `geodb/location.db.prev-20260612`.
The geo-dependent integration suites validate their ground truth against the DB
at run time and SKIP when it has drifted from the baked conf, so re-run them
after the swap (see [[qa-test-matrix]]).

### 7.4 2026-12 upstream sync

On 2026-12-07 every UA and path list was re-diffed against its upstream
sources since the 2026-11-04 pass, following [[signature-review]]. Each list
got a dated `2026-12 upstream sync` section; its header names the sources
and its comment records what was skipped or narrowed and why. The resulting
entry counts are the measured table under §7.

| List | Sources named in its 2026-12 section |
|---|---|
| `ai-crawler.list` | ai-robots-txt/ai.robots.txt `robots.json`, monperrus/crawler-user-agents, Cloudflare bot directory, vendor docs |
| `crawler.list` | monperrus/crawler-user-agents, Matomo device-detector `bots.yml`, vendor docs |
| `bot.list` | monperrus/crawler-user-agents, Cloudflare bot directory, vendor docs |
| `scanner-ua.list` | OWASP CRS `regex-assembly/913100.ra`, crawler-user-agents scanner tag |
| `scanners.list` | CISA KEV, nuclei-templates |

(`modules/ngx_http_heavybag/lists/ai-crawler.list`,
`modules/ngx_http_heavybag/lists/crawler.list`,
`modules/ngx_http_heavybag/lists/bot.list`,
`modules/ngx_http_heavybag/lists/scanner-ua.list`,
`modules/ngx_http_heavybag/lists/scanners.list`.)

**A live-log section in the same month.** Besides the upstream sync,
`scanners.list` gained a `2026-12 live-log mining: credential harvester (truncated
Chrome UA)` section. It holds paths that a credential-harvesting fleet, identified by a
truncated Chrome User-Agent, requested and that no existing pattern matched. Only secret,
credential, config and dump artefacts that a site never serves were taken: AI-tool
configs and keys, cloud credentials, DB client files and dumps, CI/build secrets, VPN
configs, VCS directories, framework debug endpoints and logs. Generic paths the fleet also
probed (`/app.js`, `/metrics`, `/config/*.json`, build manifests) were left out on
purpose, and the section comment records why
(`modules/ngx_http_heavybag/lists/scanners.list`). Its entries are counted in the measured
table under §7.

**OWASP CRS moved its scanner-UA list.** CRS deleted
`rules/scanners-user-agents.data` in commit f9723321 (2026-11-17); the list
now lives in `regex-assembly/913100.ra`, which is what the 2026-12 pass diffed
against (`modules/ngx_http_heavybag/lists/scanner-ua.list`, section comment).
The committed raw pull
`modules/ngx_http_heavybag/tests/corpus/fixtures/raw/crs-scanners-user-agents.data`
that `modules/ngx_http_heavybag/tools/build-header-fixtures.pl` still reads
is therefore a snapshot of a file that no longer exists upstream; refreshing
it means extracting from `913100.ra`.

**JA4: the export is still frozen, so a curated input was added.** The
Niicolaa/ja4db export has had no new data since 2026-05-15 and the FoxIO
mapping has not moved, so current Chrome and Safari 26 fingerprints were
missing. `modules/ngx_http_heavybag/tools/regen-ja4-list.py` now takes a third
input, the committed `modules/ngx_http_heavybag/tools/ja4-curated.csv`:
hand-measured fingerprints in the FoxIO column layout, with the source URLs
in `Notes`. Its rows go through the same single-family conflict rule as the
other inputs, and `modules/ngx_http_heavybag/lists/ja4.list` was regenerated
from all three. A new open JA4 dataset remains an open data gap (§4).

**Researched 2026-12-07, not code-verified:** the upstream source sizes for
this pass were not recorded, so there is no 2026-12 counterpart to the
§7.1 previous → current table.

## 8. nginx security advisories behind the build pin

**Researched 2026-11-04, not code-verified.** Source:
https://nginx.org/en/security_advisories.html. The build pins nginx in
`cmake/Versions.cmake` (pin history and the per-version rebuild rule are in
[[build-matrix]]). These advisories affect the earlier pin 1.31.3 and are
fixed in 1.31.6 / 1.31.7 (the 1.31.8 pin carried these fixes):

| CVE | What | Exposure condition |
|---|---|---|
| CVE-2026-95101 | `ngx_http_v3` request-body injection | HTTP/3 with `proxy_request_buffering on` |
| CVE-2026-90439 | `ngx_http_v3` heap overflow | HTTP/3 built against OpenSSL 3.5.0 or older |
| CVE-2026-15176 | see the advisory page | config-dependent |
| CVE-2026-93479 | see the advisory page | config-dependent |
| CVE-2026-97629 | see the advisory page | config-dependent |
| CVE-2026-97205 | see the advisory page | config-dependent |

The canonical configure line enables `--with-http_v3_module`
(`CMakeLists.txt`), so the HTTP/3 body-injection advisory is in scope for any
edge still on 1.31.3 that buffers request bodies. The heap overflow needs
OpenSSL 3.5.0 or older, which the pinned OpenSSL (`cmake/Versions.cmake`) is
not, so it matters only for a downstream build against an older OpenSSL. The
remaining four depend on directives an operator may or may not use; check the
advisory page against the deployed config.

**nginx 1.31.9 (released 2026-11-18) fixes ten more CVEs.** Researched
2026-11-19, not code-verified. Source: https://nginx.org/en/CHANGES. The pin is
now 1.31.9 (`cmake/Versions.cmake`); the previous pin 1.31.8 predates every fix
below.

| CVE | What | Exposure condition |
|---|---|---|
| CVE-2026-125283 | buffer overflow with `try_files` + `alias` | config-dependent (`try_files` inside an `alias` location) |
| CVE-2026-123007 | HTTP/2 flow-control window overflow | HTTP/2 enabled |
| CVE-2026-123633 | HTTP/2 use-after-free when `worker_connections` is insufficient | HTTP/2 enabled |
| CVE-2026-121810 | HTTP/3 use-after-free when `worker_connections` is insufficient | HTTP/3 enabled |
| CVE-2026-123634 | resolver use-after-free with concurrent subrequest resolution | a `resolver` in use |
| CVE-2026-113425 | mail proxy use-after-free | mail proxy enabled |
| CVE-2026-120967 | stream: the SSL handshake ran synchronously, so client certificates were verified against the default server's config instead of the SNI-selected one | stream SSL with per-server client-cert verification |
| CVE-2026-120993 | segfault with PROXY protocol v2 + dynamic SSL certificates | config-dependent |
| CVE-2026-123640 | `ngx_stream_ssl_preread` ClientHello misparse, bypassing a security restriction | `ssl_preread` in use |
| CVE-2026-118899 | endless loop while reading a request body over SSL | SSL enabled |

The canonical configure line builds `--with-http_v2_module`,
`--with-http_v3_module`, `--with-mail`, `--with-stream` and
`--with-stream_ssl_preread_module` (`CMakeLists.txt`), so the HTTP/2, HTTP/3,
mail, stream and `ssl_preread` entries are all in code this build ships; whether
a given edge is exposed still depends on its config. 1.31.9 also rejects header
lines without a colon and chunked bodies with too much framing overhead; those
behaviour changes are listed with the pin in [[build-matrix]].
