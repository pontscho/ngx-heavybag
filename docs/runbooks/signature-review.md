---
name: signature-review
type: runbook
status: active
title: Periodic review of the bot / scanner signature lists against upstream sources
description: How to check whether new bot, crawler, AI-agent and scanner signatures (UA tokens, probe paths, JA4 fingerprints) appeared upstream since the last sync, how to verify each candidate, which list it belongs in, the class-level fake-bot trap, and how the result is tested, committed and handed to deployment.
sources:
  - modules/ngx_http_heavybag/lists/ai-crawler.list
  - modules/ngx_http_heavybag/lists/crawler.list
  - modules/ngx_http_heavybag/lists/bot.list
  - modules/ngx_http_heavybag/lists/scanner-ua.list
  - modules/ngx_http_heavybag/lists/scanners.list
  - modules/ngx_http_heavybag/lists/ja4.list
  - modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c
  - modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_preaccess_handler
  - modules/ngx_http_heavybag/src/heavybag_match.c
  - modules/ngx_http_heavybag/tools/regen-ja4-list.py
  - modules/ngx_http_heavybag/tools/ja4-curated.csv
  - modules/ngx_http_heavybag/tools/regen-verified-crawler.py
verified:
  commit: 093c723
  date: 2026-12-07
links:
  - data-file-updates
  - threat-intel-sources
  - verified-crawler-geo-exemption
  - threat-model
---

# Periodic review of the bot / scanner signature lists against upstream sources

The classifier lists drift: AI vendors ship new agents every few weeks, and
scanner tooling follows new CVEs. This runbook is the review procedure. Shipping
the result to a server is [[data-file-updates]].

Cadence: monthly, and after a vendor announces a new crawler or agent. The
lists record each pass as a dated section (`# -- 2026-11 upstream sync …`), so
the newest section header tells you when the last pass ran.

## 1. Inventory

For each list, note the entry count, the newest dated section and its sources:

```sh
cd modules/ngx_http_heavybag/lists
for f in ai-crawler crawler bot scanner-ua scanners ja4; do
    printf '%-11s %5d  ' $f "$(awk '!/^#/ && NF' $f.list | wc -l)"
    awk '/^# --.*20[0-9][0-9]-[0-9][0-9].*-----$/' $f.list | tail -1; echo   # newest dated section
done
git log --format='%h %ad %s' --date=short -- .
```

| List | Matched against | Class / effect | Upstream sources |
|---|---|---|---|
| `scanner-ua.list` | User-Agent | `scanner`; blocked (404) under `waf_bot_block on` | OWASP CRS `regex-assembly/913100.ra` (the .data file was removed 2026-11-17), Matomo device-detector `regexes/bots.yml` (Security Checker), live logs |
| `ai-crawler.list` | User-Agent | `ai-crawler`; flag only, fake-bot checked | ai-robots-txt/ai.robots.txt `robots.json`, Matomo `bots.yml`, vendor crawler docs |
| `crawler.list` | User-Agent | `crawler`; flag only, fake-bot checked | monperrus/crawler-user-agents `crawler-user-agents.json`, Matomo `bots.yml`, vendor crawler docs |
| `bot.list` | User-Agent | `bot`; flag only | Matomo `bots.yml`, live logs |
| `scanners.list` | `r->uri` (path, no query) | blocked with the line's action | OWASP CRS `restricted-files.data` / `lfi-os-files.data`, nuclei-templates `http/cves/<year>/`, CISA KEV, live logs |
| `ja4.list` | JA4 of the TLS ClientHello | feeds `$waf_ua_is_spoofed` | generated, see [§6](#6-ja4list) |

UA priority is scanner → ai-crawler → crawler → bot; the first list that
matches wins (`modules/ngx_http_heavybag/src/heavybag_match.c`, the class
enum order). Vendor crawler documentation worth checking each pass: OpenAI,
Anthropic, Google (common crawlers, special-case crawlers, user-triggered
fetchers), Microsoft/Bing, Apple, Perplexity, Mistral, DuckDuckGo, Meta,
Amazon, ByteDance, xAI, Brave, Yandex. Aggregators: Dark Visitors and the
Cloudflare Radar verified-bot directory.

## 2. Collect candidates

Diff each upstream source against the list, preferably on its machine-readable
file and its commit history since the date of the newest list section. A web
research minion does this well if it gets the current tokens inline and is
told to return only uncovered tokens, each with a fetched source URL; give it
no room to invent tokens.

A candidate is "covered" when an existing line already matches a realistic full
UA string for it (`Googlebot` covers `Googlebot-News`). Check that
mechanically with the list's own semantics, every line a case-insensitive
unanchored regex:

```sh
python3 -I - lists/ai-crawler.list 'Mozilla/5.0 (compatible; NewBot/1.0; +https://example.com/bot)' <<'EOF'
import re, sys
pats = [l.strip() for l in open(sys.argv[1]) if l.strip() and not l.lstrip().startswith('#')]
for ua in sys.argv[2:]:
    hit = [p for p in pats if re.search(p, ua, re.I)]
    print('COVERED' if hit else 'MISSING', hit, ua)
EOF
```

Python `re` and PCRE2 agree on the simple tokens these lists use; for anything
with lookarounds or possessive quantifiers, test in nginx instead.

## 3. Verify each candidate

Accept a UA token only if all of these hold:

1. **It is sent.** The vendor documents it as a User-Agent token, or it is seen
   in real logs. Product tokens that exist only for `robots.txt`
   (`Google-Extended`, `Applebot-Extended`) never appear in a request; listing
   them is harmless but adds nothing.
2. **It is distinctive.** Never a bare `bot`, `spider`, `crawl`, `agent` or
   `Mozilla`, and no dictionary word that can occur in a browser or library UA
   (the reasons `Codex`, `Cursor`, `Dot`, `Muse` were skipped are in
   `ai-crawler.list`'s 2026-11 section). Anchor or lengthen a short token
   (`9bot/`, `curl/`, `^Java/`).
3. **It is not already caught by an earlier list.** A token that scanner-ua
   already matches never reaches the crawler lists.
4. **The class is right.** AI training, AI search and AI user-triggered agents
   go to ai-crawler; search engines, archives and survey indexers to crawler;
   link unfurlers, SEO, monitoring, feed readers and HTTP libraries to bot;
   self-identifying recon and exploit tools to scanner-ua.

Two extra bars:

- **scanner-ua blocks.** A false positive there drops real traffic. Before
  adding, replay the token against the edge's own access log (requests that
  were served 2xx); any hit on served traffic rejects the token.
- **crawler and ai-crawler carry the fake-bot check.** With
  `waf_fake_bot_block on`, a request classified into one of these classes is
  answered 403 `fake_bot` when its client IP is outside that class's
  `waf_verified_bot` CIDR list
  (`modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_preaccess_handler`).
  The check is per class, not per vendor. So a new token for a vendor whose
  addresses are not in that class's generated list turns every genuine request
  from it into a block. For each new crawler or AI token, check whether the
  vendor publishes a range file and whether
  `tools/regen-verified-crawler.py --list-sources` has a preset for it; if not,
  say so in the proposal, because the operator decides whether the token goes
  in anyway (Meta, Bytespider and xAI publish no ranges; see
  [[verified-crawler-geo-exemption]]).

For `scanners.list`, a candidate path must not match anything the edge serves:
the baseline is `/`, `/app.*` and static assets, and generic routes (`/admin`,
`/api`, `/graphql`, `/login`, `/app.js`, `/app.json`, `/mcp`) are off limits.
Read the file's header and existing catch-alls (`\.php`, `.ya?ml`,
`.properties`, `^/wp-`) first; most new CVE paths are already covered by them.
Anchor every new pattern with `^` or `(^|/)`. Paths mined from live logs follow the same
rule. A credential or secret pattern needs a dot or a file extension, so that API routes
such as `/api/v1/smtp/credentials` stay untouched. Leave out generic files a scanner
merely also probed (`/app.js`, `/metrics`, build manifests); the `2026-12 live-log mining`
section comment in `modules/ngx_http_heavybag/lists/scanners.list` is the worked example.
Before committing, replay the candidates against the edge's own served traffic: no 2xx
request may match.

## 4. Propose, then edit

Present the verified candidates as one table (token or pattern, vendor,
class, evidence URL, fake-bot range status, false-positive note) and get the
partner's approval before editing. Then append a new dated section to each
touched list, in the existing style:

```
# -- 2026-12 upstream sync (<sources>, researched 2026-12-DD) ---------------
# <what was deliberately skipped and why>
NewToken
```

UA lists take whole-line comments only: an inline `# …` becomes part of the
regex ([[data-file-updates]], file formats).

## 5. Test and commit

```sh
cmake --build build --target heavybag_module
cd build && ctest -E 'build_matrix|soak' --output-on-failure
```

A list change can move `$waf_type` for replayed traffic, which shifts the
replay and honeypot expectations; the regression fixture freezes only reason
and status. If `heavybag_regression` fails because of an intended
classification change, re-freeze it in a separate commit (as `db06b31` did
after the 2026-11 sync). `heavybag_replay`'s false-positive gate must stay
green.

Commit the lists (`lists: 2026-MM upstream sync`), then update
[[threat-intel-sources]] §7 (upstream state table, entry counts) through a
wiki ingest. Deployment is [[data-file-updates]] §"Procedure: repo →
production"; tell whoever deploys the new list md5s.

## 6. ja4.list

`ja4.list` is generated by `modules/ngx_http_heavybag/tools/regen-ja4-list.py`
and is never hand-edited. Its documented inputs are the Niicolaa/ja4db-export
CSV, frozen since 2026-05-15, FoxIO-LLC/ja4 `ja4plus-mapping.csv`, and the
committed `modules/ngx_http_heavybag/tools/ja4-curated.csv`, which holds
hand-measured fingerprints of browser releases newer than the export (FoxIO
column format, one source URL per row in `Notes`). A review pass therefore
checks whether a source moved: new commits to the FoxIO mapping, a new open JA4
dataset with a usable licence, or a published measurement of a new browser
release worth a curated row. Curated rows go through the same single-family
consensus rule: a key the export already ties to another family stays omitted,
so leave it out of the curated file. If nothing moved, a re-run reproduces the
current table and there is nothing to do. A new dataset needs a generator
change first.

JA4 sorts ciphers and extensions before hashing, so browser-side order
randomisation does not change a fingerprint; a new cipher, extension or ALPN
in a browser release does.
