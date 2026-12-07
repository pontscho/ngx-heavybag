---
name: overview
type: overview
status: active
title: Project Overview — ngx_http_heavybag (edge firewall)
description: What heavybag is, its architecture, and the map to every wiki page.
sources:
  - README.md
  - modules/ngx_http_heavybag/config
  - cmake/Versions.cmake
verified:
  commit: c53d11d
  date: 2026-12-07
links:
  - verified-crawler-geo-exemption
  - threat-model
  - mail-authhttp
  - build-matrix
  - data-file-updates
  - signature-review
  - threat-intel-sources
  - stress-testing
  - stress-campaign
  - qa-findings
  - qa-test-matrix
  - qa-subunit-inventory
  - honeypot-B-plan
  - stats-implementation-plan
  - user-agent-plan
  - roadmap
---

# Project Overview — heavybag

heavybag is a lean, fast **edge firewall** for vanilla nginx, shipped as a
dynamic C module (one `.so` carrying **two** nginx modules — HTTP + stream —
plus an `ngx_mail` `auth_http` content handler) over a single IP-reputation
core `README.md`. It is *not* a deep WAF: it does scanner-path blocking,
User-Agent classification (`$waf_type`), Apache fingerprint spoofing, embedded
nanolibloc geo/reputation filtering, and HTTP + SMTP + stream (L4) protection
driven by the same reputation engine. It replaces a legacy
`nginx-firewall.conf` of ~130 location-based scanner rules with compiled,
anchored, hot-reloadable rules `README.md`.

## Architecture in one breath

Three entry points ("heads") converge on the *same*
`modules/ngx_http_heavybag/src/heavybag_reputation.c:ngx_http_heavybag_reputation_check`:
the HTTP `PREACCESS` handler, the SMTP `auth_http` endpoint
`modules/ngx_http_heavybag/src/heavybag_authhttp.c:ngx_http_heavybag_authhttp_handler`,
and the stream `ACCESS` handler
`modules/ngx_http_heavybag/src/heavybag_stream.c:ngx_stream_heavybag_handler`.
The HTTP head adds the request-aware layers (UA classification + signatures in
`modules/ngx_http_heavybag/src/heavybag_match.c`, descriptive UA parse in
`modules/ngx_http_heavybag/src/heavybag_ua_parse.c`, JA4 + spoof in
`modules/ngx_http_heavybag/src/heavybag_ja4.c`). The only shared state is the
read-only mmap'd geo DB `modules/ngx_http_heavybag/src/heavybag_geo.c`, two
lock-free shm zones — the rate limiter
`modules/ngx_http_heavybag/src/heavybag_rate.c` and the statistics endpoint
`modules/ngx_http_heavybag/src/heavybag_status.c` — and, only when
`waf_rdns_cache` is configured, a mutex-guarded slab zone caching
forward-confirmed reverse DNS results
`modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_set_rdns_cache`.
Full directive reference,
build instructions, and per-head behaviour live in `README.md`.

The reputation *configuration* is shared too, not only the decision: the
merge, the fail-closed geo-dependency validation and the directive setters for
geo/ASN/flag/block/allow lists live once in `heavybag_reputation.c`
(`modules/ngx_http_heavybag/src/heavybag_reputation.c:ngx_http_heavybag_rep_conf_merge`,
`modules/ngx_http_heavybag/src/heavybag_reputation.c:ngx_http_heavybag_rep_conf_validate`),
and the HTTP and stream heads both call into them, so the two heads cannot
drift apart on inheritance or validation order.

## Behaviour worth knowing before reading the code

- **Unknown-geo sources pass by default.** A source the geo DB has no record
  for passes the reputation stage (the deny-list convention). Denying it is an
  explicit opt-in, the `unknown` token of `waf_flag_block`
  `modules/ngx_http_heavybag/src/heavybag_reputation.c:ngx_http_heavybag_flag_add`;
  the README warns that it also denies loopback/RFC1918 `README.md`.
- **Mail head trusts `Client-IP` only from an authenticated caller.** The
  forwarded address is honoured only when the peer is loopback/unix **and** the
  request carries an `X-WAF-Key` that constant-time-matches
  `waf_mail_trusted_secret`; every other case judges the real connection peer
  `modules/ngx_http_heavybag/src/heavybag_authhttp.c:ngx_http_heavybag_authhttp_caller_trusted`,
  `modules/ngx_http_heavybag/src/heavybag_authhttp.c:ngx_http_heavybag_authhttp_secret_eq`.
  `waf_mail_failopen` (default on) still allows an *authenticated* request whose
  `Client-IP` is missing or unparseable, by design `README.md`. Details in
  [[mail-authhttp]].
- **Verified crawlers can pass the geo whitelist, and nothing else is
  lifted.** With `waf_geo_whitelist_verified_bot on` (HTTP only), a
  `crawler` / `ai-crawler` UA whose IP is in its class's `waf_verified_bot`
  list passes a `geo_whitelist` miss. As a fallback, so does one that passes
  forward-confirmed reverse DNS against `waf_verified_bot_rdns` suffixes; that
  check is asynchronous on the core resolver and fails closed. Every other
  reputation deny and every later stage still applies, and the allow renders
  `$waf_reason=verified_bot`
  `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_preaccess_handler`.
  The rationale is in [[verified-crawler-geo-exemption]].
- **The default allowlist scope skips everything after it.** With
  `waf_allowlist_scope full` (the default), an allowlisted client skips every
  later stage, the fake-bot check included. The scope directive is HTTP-only;
  the stream head always behaves as `full` `README.md`.
- **Subrequests are not re-inspected.** Only the main request runs the
  pipeline (`r != r->main` bail), so a stricter ruleset on a subrequest's target
  location never applies `README.md`.
- **PCRE2 is a build requirement.** The bounded regex helper
  `modules/ngx_http_heavybag/src/heavybag_match.c:ngx_http_heavybag_regex_exec`
  has a PCRE2 arm with match/depth limits; the PCRE1 arm is an `#error` outside
  the unit-test build.
- **The `.so` is bound to one nginx version.** nginx, OpenSSL and PCRE2 are
  pinned in `cmake/Versions.cmake`, and the module must be rebuilt for every
  nginx bump rather than copied across versions `README.md`. Details and the
  pin rationale in [[build-matrix]].
- **Per-flag block counters count bits, not requests.** A request matching two
  network-flag bits bumps two per-flag slots, and a flag verdict that carries
  no bit (the `unknown` deny, or a `flag_cc` code such as Tor's `T1`) bumps
  none, so the per-flag sum does not reconcile with the `flag` reason total
  `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_preaccess_handler`,
  `modules/ngx_http_heavybag/src/heavybag_status.c`, `README.md`.

## Subsystems (by source directory)

- **HTTP module glue** — directives, phases, merge, `$waf_*` variables, and
  the asynchronous FCrDNS verifier with its shared result cache
  `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_rdns_verify`.
- **Reputation core** — the shared allow/block/geo/asn/flag/country decision
  plus the shared rep-conf merge/validate/setter layer
  `modules/ngx_http_heavybag/src/heavybag_reputation.c`.
- **Geo / signature verify** — IPFire `location.db` reader + load-time ECDSA
  P-521 verify `modules/ngx_http_heavybag/src/heavybag_geo.c:ngx_http_heavybag_geo_verify`;
  the IPv4-mapped root descent refuses a malformed tree at load time
  `modules/ngx_http_heavybag/src/heavybag_geo.c:ngx_http_heavybag_geo_ipv4root`.
- **Signature matching** — scanner/args/cookie/referer buckets + UA classify
  `modules/ngx_http_heavybag/src/heavybag_match.c:ngx_http_heavybag_scanner_lookup`.
- **Rate limiting** — lock-free per-IP token bucket
  `modules/ngx_http_heavybag/src/heavybag_rate.c:ngx_http_heavybag_rate_check`.
- **Statistics** — lock-free counters, plain/json/prometheus
  `modules/ngx_http_heavybag/src/heavybag_status.c`.
- **Stream (L4) head** and **mail (SMTP) head** —
  `modules/ngx_http_heavybag/src/heavybag_stream.c`,
  `modules/ngx_http_heavybag/src/heavybag_authhttp.c`.

## Page map

- [[mail-authhttp]] — the mail (SMTP) `auth_http` head: caller trust model,
  `waf_mail_failopen`, counter accounting, `Auth-Status` outputs.
- [[build-matrix]] — runbook for the build-portability matrix
  (`heavybag_build_matrix`) and the `heavybag_module` self-heal.
- [[data-file-updates]] — runbook for updating lists, the JA4 table and the
  geo DB on a running server (formats, reload-only model, repo → server
  procedure, geo DB cron).
- [[signature-review]] — runbook for the periodic review of the bot, crawler,
  AI-agent and scanner signature lists against their upstream sources.
- [[threat-model]] — empirical attack-surface analysis and the data-driven
  rule-tuning loop (A–D).
- [[threat-intel-sources]] — external feeds for the header-attack fixtures.
- [[honeypot-B-plan]] — detect-mode FP/TP replay harness (decision record).
- [[stats-implementation-plan]] — statistics / status subsystem design.
- [[user-agent-plan]] — descriptive UA parser + JA4/UA spoof design.
- [[verified-crawler-geo-exemption]] — why verified crawlers may pass the geo
  whitelist: CIDR first, FCrDNS fallback, ASN-only and shared-cloud suffixes
  rejected (decision record).
- [[stress-testing]] — operational stress/load testing guide.
- [[stress-campaign]] — stress campaign ledger and result tables.
- [[qa-findings]] — QA hardening campaign findings ledger and fix dispositions.
- [[qa-test-matrix]] — the permanent unit/integration/build regression net.
- [[qa-subunit-inventory]] — per-translation-unit risk and unit-test coverage.
- [[roadmap]] — known-but-unscheduled work by horizon (generated by
  `roadmap.py`; never hand-edited).

> Build, configuration, and the full directive reference are in the
> repo-root `README.md` (linked, not duplicated here).
