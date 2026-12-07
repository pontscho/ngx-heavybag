---
name: verified-crawler-geo-exemption
type: adr
status: draft
title: Decision — Verified-crawler exemption from the geo whitelist (CIDR first, FCrDNS fallback)
description: Decision record for waf_geo_whitelist_verified_bot — why verified crawlers may pass a waf_geo_whitelist miss, why published CIDR lists are primary and forward-confirmed reverse DNS only a fallback, and why ASN-only exemption and shared cloud suffixes were rejected.
sources:
  - modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_preaccess_handler
  - modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_rdns_verify
  - modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_set_verified_bot_rdns
  - modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_set_rdns_cache
  - modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_rdns_evict_locked
  - modules/ngx_http_heavybag/src/ngx_http_heavybag.h
  - modules/ngx_http_heavybag/src/heavybag_rep.h
  - modules/ngx_http_heavybag/src/heavybag_status.c
  - modules/ngx_http_heavybag/tools/regen-verified-crawler.py
  - modules/ngx_http_heavybag/tests/fake-dns.py
  - modules/ngx_http_heavybag/tests/run-reputation-precedence.sh
  - modules/ngx_http_heavybag/tests/run-config-tests.sh
verified:
  commit: c53d11d
  date: 2026-12-07
links:
  - threat-model
  - threat-intel-sources
  - data-file-updates
  - overview
  - stats-implementation-plan
---
# Decision — Verified-crawler exemption from the geo whitelist

**Status:** draft decision record (feature shipped; record awaiting partner
review before promotion). **Scope:** HTTP head only.

`waf_geo_whitelist` hides a site (404) from every country not on the list,
and that includes the search and AI crawlers an operator wants to be indexed
by, most of which crawl from outside a narrow whitelist. This record captures
how heavybag lets a *verified* crawler through that one verdict without
opening the whitelist to anyone who merely claims to be a crawler. The
directive is `waf_geo_whitelist_verified_bot on`, default off
`modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_preaccess_handler`.
The operator-facing reference is the "Verified crawlers and the geo whitelist"
section of `README.md`.

## Context

- The reputation stage runs first in PREACCESS, so on a geo-whitelisted edge a
  crawler from outside the listed countries never reaches the UA, fake-bot or
  path stages; it is logged `geo_whitelist` and gets the 404 (see
  [[threat-model]] §8).
- The live-log pass in [[threat-model]] §8 found that about 99% of claimed-bot
  traffic came from the wrong ASN, almost all of it one cloud fleet rotating
  its UA. An exemption keyed on the UA alone would hand the whitelist to that
  fleet.
- Crawler operators publish two kinds of proof: IP-range JSON files (Google,
  Bing, the AI operators listed in [[threat-intel-sources]] §7.2), and
  forward-confirmed reverse DNS (FCrDNS) as a documented verification method
  (Google and Bing document both).
- The earlier "per-operator range verification is not worth building" call
  ([[threat-intel-sources]] §7.2) was about *fake-bot* hardening: under a narrow
  whitelist, fake bots are already refused by the reputation stage. This record
  answers a different need, letting *genuine* crawlers through the whitelist,
  and does not change the fake-bot stage.

## Decision

1. **Lift only the `geo_whitelist` verdict, nothing else.** The lift happens on
   the HTTP side after `reputation_check()` returns, so allowlist, blocklist,
   network flags, `waf_asn_block` and the special-source codes have already
   decided. A no-record miss is not lifted when `waf_flag_block unknown` is set.
   Every later stage (method, rate, spoof, `waf_bot_block`, fake-bot, scanner,
   signatures) still runs and can still block
   `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_preaccess_handler`.
   `reputation_check()` itself is untouched, so the stream and mail heads
   cannot produce the new outcome. An allowed request renders the new allow
   reason `verified_bot` `modules/ngx_http_heavybag/src/heavybag_rep.h`, and
   each lift bumps `http_verified_bot_geo_bypass`
   `modules/ngx_http_heavybag/src/heavybag_status.c:ngx_http_heavybag_status_plain`.
2. **Who qualifies: a `crawler` / `ai-crawler` UA whose canonical client IP is
   in that class's `waf_verified_bot` CIDR list.** Matching is class-level,
   not vendor-level: if Google and Bing ranges share one `crawler` list, a
   Googlebot UA from a Bing range passes. Separate classes are the tool when
   that matters.
3. **The published CIDR list is the primary proof; FCrDNS is a fallback
   only (partner decision).** `waf_verified_bot_rdns <class> <suffix>…` runs
   only when the CIDR check did not lift the verdict (no list for the class,
   or the IP is outside it) and the class has suffixes configured
   `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_rdns_verify`.
   The CIDR check is stateless and costs no DNS; rDNS adds request-path I/O,
   a cache and a DoS surface. It is therefore kept for crawlers that publish
   no list. The offline list producer is
   `modules/ngx_http_heavybag/tools/regen-verified-crawler.py`
   (see [[data-file-updates]]).
4. **Shared cloud and hosting zones are never acceptable rDNS suffixes.** Any
   tenant of such a zone can get a forward-confirming PTR. Every Compute
   Engine VM, for example, has one under `bc.googleusercontent.com`, so that
   suffix would be a full bypass for any cloud customer sending a Googlebot
   UA. The suffix setter refuses, at config load, any suffix equal to or below
   a built-in shared-tenant zone list (`googleusercontent.com`,
   `amazonaws.com`, the Azure, CloudFront, App Engine, Heroku, Linode,
   DigitalOcean and Vultr tenant zones), and any single-label suffix
   `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_set_verified_bot_rdns`.
5. **The CIDR lists come from a reviewed preset table, one file per class.**
   The generator selects sources by name (`--source`), and the groups
   `crawler` and `ai_crawler` are exactly the two `waf_verified_bot` classes,
   so each class gets its own file and the class-level matching of item 2
   never mixes search-engine and AI-crawler ranges. The generated header names
   the class, and a run that mixes classes warns
   (`modules/ngx_http_heavybag/tools/regen-verified-crawler.py:GROUPS`,
   `modules/ngx_http_heavybag/tools/regen-verified-crawler.py:main`). A preset
   is admitted only if the operator publishes a machine-readable prefix file
   at a stable HTTPS URL on its own domain and the bot's UA can be checked
   against it. Each preset is fetched, redirects included, only from its own
   host, so selecting one preset never opens another's host
   (`modules/ngx_http_heavybag/tools/regen-verified-crawler.py:PRESETS`,
   `modules/ngx_http_heavybag/tools/regen-verified-crawler.py:check_url`).
   The one non-JSON preset is `claude-agent`: Anthropic publishes the
   Claude-Agent egress addresses as a SAIL file on its own host
   (`claude.com/.well-known/sail`). A fail-closed parser accepts only the TOML
   subset SAIL uses. Every `[[prefix_sets]]` table is taken, not only the sets
   the Claude-Agent `[[services]]` entry names (an operator decision), and each
   prefix passes the same checks as a JSON one
   (`modules/ngx_http_heavybag/tools/regen-verified-crawler.py:parse_sail`,
   `modules/ngx_http_heavybag/tools/regen-verified-crawler.py:check_prefix`).

## Alternatives rejected

- **ASN-only exemption** (lift the whitelist for any crawler UA from the
  operator's ASN). Rejected: Google's AS15169 also originates Google Cloud
  tenant traffic, so an ASN key cannot tell Googlebot from a customer VM, and
  the impostor fleet from [[threat-model]] §8 is exactly that kind of cloud
  traffic. The same reasoning is why `googleusercontent.com` is refused as an
  rDNS suffix.
- **rDNS as the primary or only proof.** Rejected (partner decision, item 3):
  it puts DNS on the request path for every new address, it can be loaded by
  an attacker with many addresses, and its answer is only as good as the
  resolver. The operators' published lists are cheaper and deterministic.
- **UA-only exemption.** Rejected: the UA is the attacker's word, and the
  live-log evidence shows rotating crawler UAs from the wrong networks.
- **Google's user-triggered-fetchers ranges as a preset.** Rejected: those
  ranges reverse-resolve into the App Engine tenant zone, so any App Engine
  tenant can fetch from them with any UA. Being in range does not prove the
  request is Google's; it is item 4's shared-tenant problem in CIDR form.
  Google-Agent is a different file: its `user-triggered-agents.json` carries
  Google-owned ranges, so it is admitted as the `ai_crawler` preset
  `google-agent`. The `user-triggered-fetchers-google.json` variant is not a
  preset pending an operator decision, because Google does not say whether it
  covers Apps Script or App Engine user code
  (`modules/ngx_http_heavybag/tools/regen-verified-crawler.py:PRESETS`).
- **Amazon (Amazonbot) as a preset.** Rejected for now: the addresses are
  published only as bare IPs inside an HTML page, with no prefix file to
  validate. Scraping HTML would bypass the fail-closed JSON validation.
- **Meta (including HatchFeed), Bytespider and xAI presets.** Not possible:
  none of them publishes a range file. Their crawlers can only be verified by rDNS, if at all.
- **Changing `reputation_check()`** so the exemption applies to every head.
  Rejected: the stream and mail heads have no UA, and the shared decision
  function stays identical across heads.

## Consequences and bounds of the rDNS fallback

- **Never fails open.** NXDOMAIN, a suffix mismatch, a forward mismatch,
  SERVFAIL, a timeout or the concurrency cap all leave the 404 standing
  `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_rdns_verify`.
- **Asynchronous, one deadline.** A cache miss suspends the request in
  PREACCESS while the core resolver runs PTR, then A/AAAA. Both steps share one
  `resolver_timeout` deadline, so the forward step gets only what the PTR step
  left `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_rdns_ptr_handler`.
  A `resolver` and `waf_rdns_cache` are config-time requirements for every
  location the suffixes apply to
  `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_merge_loc_conf`.
- **Safe cancel.** The lookup state lives in a per-request job object owned by
  the request pool, not in the module ctx. An internal redirect or client
  abort while a lookup is pending therefore orphans or cancels the job instead
  of letting a resolver handler write into a stale ctx
  `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_rdns_owned`,
  `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_rdns_cleanup`.
  The per-worker pending cap is `HEAVYBAG_RDNS_MAX_PENDING`
  (`modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c`); over the cap a
  request is simply not verified.
- **Shared cache that a flood cannot flush.** `waf_rdns_cache zone=… valid=…
  invalid=…` (http main only) caches by client address with valid and invalid
  TTLs. Errors and timeouts get a fixed short TTL (`HEAVYBAG_RDNS_ERROR_TTL`)
  `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_set_rdns_cache`.
  When the slab is full, eviction takes expired entries first, then
  non-confirmed ones, and displaces a CONFIRMED entry only to insert another
  confirmed one. Rotating through never-confirming addresses cannot push a
  genuine crawler's verdict out
  `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_rdns_evict_locked`.
- **Observability.** `http_rdns_lookups`, `http_rdns_cache_hits`,
  `http_rdns_verified` and `http_rdns_failed` count DNS operations
  `modules/ngx_http_heavybag/src/heavybag_status.c:ngx_http_heavybag_status_plain`
  (the status subsystem is in [[stats-implementation-plan]]).
- **XFF is load-bearing.** The exemption is an allow decision on the client IP,
  so the canonical IP is only as trustworthy as `waf_trusted_proxy`.

## How it is held in place

- `modules/ngx_http_heavybag/tests/run-reputation-precedence.sh`: the VB block
  covers the CIDR lift and its precedence. The RD block covers the rDNS
  fallback against a loopback table-driven DNS responder,
  `modules/ngx_http_heavybag/tests/fake-dns.py`: verdicts, counters, query
  counts, suspend/resume counted once, timeouts, the shared deadline, internal
  redirects and client aborts mid-lookup, and CONFIRMED entries surviving an
  eviction flood.
- `modules/ngx_http_heavybag/tests/run-config-tests.sh` (the V19 series): class
  tokens, suffix normalization, single-label and shared-tenant refusals
  (label-bounded), and the `waf_rdns_cache` / `resolver` requirements.
- `modules/ngx_http_heavybag/tests/unit/test-regen-verified-crawler.py`: the
  list generator's validation and atomic-write behaviour, an unchanged prefix
  set leaving the existing list untouched (bytes and mtime;
  `modules/ngx_http_heavybag/tools/regen-verified-crawler.py:existing_prefixes`),
  the preset table
  pinned name by name (class and URL), the groups equal to the classes, the
  excluded sources never offered, and the per-source host pins.

## Measurement at decision time

On 2026-12-07 a live run of the generator gave 1220 unique prefixes for the
`crawler` group and 961 for the `ai_crawler` group. These are dated
measurements of the operators' published files on that day, recorded for
this decision only; they change whenever an operator republishes, and the
generator's `--min` shrink guard (default 50) is what protects a live list.
