---
name: qa-subunit-inventory
type: analysis
status: active
title: QA Subunit Inventory & Unit-Test Coverage
description: Per-translation-unit line counts, unit-test presence, risk classification, and the known landmines for the ngx_http_heavybag module.
sources:
  - modules/ngx_http_heavybag/src/heavybag_ua_parse.c
  - modules/ngx_http_heavybag/src/heavybag_match.c
  - modules/ngx_http_heavybag/src/heavybag_geo.c
  - modules/ngx_http_heavybag/src/heavybag_rate.c
  - modules/ngx_http_heavybag/src/heavybag_ja4.c
  - modules/ngx_http_heavybag/src/heavybag_reputation.c
  - modules/ngx_http_heavybag/src/heavybag_spoof.c
  - modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c
  - modules/ngx_http_heavybag/src/heavybag_status.c
  - modules/ngx_http_heavybag/src/heavybag_stream.c
  - modules/ngx_http_heavybag/src/heavybag_authhttp.c
  - modules/ngx_http_heavybag/tests/unit/test-authhttp.c
verified:
  commit: 04cbd23
  date: 2026-12-07
links:
  - qa-findings
  - qa-test-matrix
  - overview
  - threat-model
  - verified-crawler-geo-exemption
---
# QA Subunit Inventory & Unit-Test Coverage

> Recon snapshot of the `ngx_http_heavybag` translation units taken during the
> QA hardening campaign (2026-06-17): per-TU line counts, unit-test presence,
> and a risk classification, plus the cross-session "known landmines" notes.
> The severity-grouped findings these subunits produced — and their fix
> dispositions — live in [[qa-findings]]. See [[overview]] for the subsystem
> map and [[threat-model]] for the attack-surface analysis.

## Subunit inventory & unit-test coverage (recon, 2026-06-17)

### Shared analysis libs (unit-testable in isolation)
| Subunit | Lines | Unit test | Risk |
|---|---|---|---|
| `heavybag_ua_parse.c` | 769 | yes | medium |
| `heavybag_match.c` | 596 | **none** | high |
| `heavybag_geo.c` | 497 | **none** | high (nanolibloc layout) |
| `heavybag_rate.c` | 500 | **none** | high (shared mem) |
| `heavybag_ja4.c` | 424 | yes | medium |
| `heavybag_reputation.c` | 344 | **none** | high (shared mem) |
| `heavybag_spoof.c` | 315 | **none** | medium (UA↔JA4, r->ctx mine) |

### nginx integration glue (runtime-bound)
| Subunit | Lines | Unit test | Risk |
|---|---|---|---|
| `ngx_http_heavybag_module.c` | 2922 | **none** | critical (the giant) |
| `heavybag_status.c` | 796 | **none** | medium |
| `heavybag_stream.c` | 617 | **none** | high (L4) |
| `heavybag_authhttp.c` | 321 | **none** | medium |

**Headline gap:** 9 of 11 translation units have no unit tests — including the two highest-risk classes (geo memory-layout, shared-memory concurrency in rate/reputation/status).

### Current size and risk (re-checked at e3aa83b)

The line counts in the two tables above are the 2026-06-17 recon and stay as
recorded. Current physical line counts, rendered from the tree:

<!-- BEGIN MEASURED: heavybag-src-line-counts -->
| translation unit | lines |
|---|---:|
| `heavybag_ua_parse.c` | 839 |
| `heavybag_match.c` | 978 |
| `heavybag_geo.c` | 692 |
| `heavybag_rate.c` | 712 |
| `heavybag_ja4.c` | 441 |
| `heavybag_reputation.c` | 660 |
| `heavybag_spoof.c` | 312 |
| `ngx_http_heavybag_module.c` | 4711 |
| `heavybag_status.c` | 1039 |
| `heavybag_stream.c` | 575 |
| `heavybag_authhttp.c` | 555 |
<!-- END MEASURED: a2d5db5bf25a -->

Risk changes since the recon:

- **`ngx_http_heavybag_module.c` grew most, and its risk grew with it.** The
  verified-crawler geo exemption ([[verified-crawler-geo-exemption]]) put a
  whole asynchronous subsystem into the glue TU:
  - the FCrDNS verifier, which suspends PREACCESS on the core resolver
    (`modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_rdns_verify`);
  - two chained resolver handlers sharing one deadline
    (`modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_rdns_ptr_handler`);
  - a per-request job object with pool-cleanup cancel and an ownership check
    (`modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_rdns_owned`);
  - a mutex-guarded slab rbtree/LRU cache with confirmed-entry-protecting
    eviction
    (`modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_rdns_evict_locked`).

  This is the module's first request-suspending, callback-driven code and its
  first mutex-locked shared structure, so the TU stays **critical**. It now has
  lifetime and concurrency risk on top of its size. None of it has a unit
  suite. It is netted only at the integration layer, by the RD block of
  `heavybag_repprec` against a fake DNS responder ([[qa-test-matrix]],
  extension section).
- **`heavybag_status.c`** gained five HTTP counters, plumbed through the
  snapshot and all three serializers. The snapshot field mapping is
  unit-checked (`modules/ngx_http_heavybag/tests/unit/test-stat-cc.c`); risk is
  unchanged (medium).

### Current unit-test coverage (re-checked at e3aa83b)

The table above is the 2026-06-17 recon and stays as recorded. Since then the
test-matrix round ([[qa-test-matrix]]) and the S9 fix series closed most of the
gap. Each of these TUs now has a unit suite that `#include`s the production
`.c` directly:

- `heavybag_rate.c` — `modules/ngx_http_heavybag/tests/unit/test-rate.c`, plus the concurrency bench `modules/ngx_http_heavybag/tests/unit/test-rate-stress.c`.
- `heavybag_geo.c` — `modules/ngx_http_heavybag/tests/unit/test-geo.c`.
- `heavybag_match.c` — `modules/ngx_http_heavybag/tests/unit/test-match.c` (PCRE2 arm) and `modules/ngx_http_heavybag/tests/unit/test-match-pcre1.c` (the PCRE1 arm, reachable only in the unit build because a shipped build `#error`s on it, `modules/ngx_http_heavybag/src/heavybag_match.c:ngx_http_heavybag_regex_exec`).
- `heavybag_reputation.c` — `modules/ngx_http_heavybag/tests/unit/test-reputation.c`.
- `heavybag_status.c` (the cc table, field-wise snapshot and render clamp, not the HTTP handler) — `modules/ngx_http_heavybag/tests/unit/test-stat-cc.c`.
- `heavybag_ja4.c` — `modules/ngx_http_heavybag/tests/unit/test-ja4.c` and `modules/ngx_http_heavybag/tests/unit/test-ja4-extract.c`.
- `heavybag_ua_parse.c` — `modules/ngx_http_heavybag/tests/unit/test_heavybag_ua_parse.c`. Its `ua_webkit` suite nets the OS gate on the bare `AppleWebKit/` arm (`safari` only on an Apple OS, `androidbrowser` on Android, otherwise later arms decide), `modules/ngx_http_heavybag/src/heavybag_ua_parse.c:heavybag_ua_try_browser`.
- `heavybag_authhttp.c` (only the constant-time secret compare, not the handler) — `modules/ngx_http_heavybag/tests/unit/test-authhttp.c`. Built with `-DHEAVYBAG_AUTHHTTP_UNIT_TEST`, which compiles just `modules/ngx_http_heavybag/src/heavybag_authhttp.c:ngx_http_heavybag_authhttp_secret_eq` behind a small type shim and guards the nginx-coupled remainder out (`modules/ngx_http_heavybag/tests/unit/run-unit-tests.sh`).

Still **no unit suite** (covered only at the integration layer): `heavybag_spoof.c`,
`heavybag_stream.c`, the rest of `heavybag_authhttp.c` (the mail trust model is netted by
`modules/ngx_http_heavybag/tests/run-mailauth-fuzz.sh`), and
`ngx_http_heavybag_module.c` (including the FCrDNS code, netted by the RD
block of `modules/ngx_http_heavybag/tests/run-reputation-precedence.sh`).
The offline tool `modules/ngx_http_heavybag/tools/regen-verified-crawler.py` is
not a TU, but it has its own unit suite,
`modules/ngx_http_heavybag/tests/unit/test-regen-verified-crawler.py`. The module TU's per-country accounting is netted
at the integration layer: the detect arm of
`modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_finalize_decision`
books the country from the verdict's own geo result, and the `geoacct.test`
vhost of `modules/ngx_http_heavybag/tests/heavybag-stat-test.conf` asserts that
a blocklist early return, with or without a rewrite-phase `$waf_country` read,
books no country (`modules/ngx_http_heavybag/tests/run-stat-tests.sh`).

## Known landmines (from prior work)

- nginx clears `r->ctx` on internal redirect → per-connection data used across HTTP phases must come from SSL ex-data, NOT request ctx.
- The same `r->ctx` reset bites asynchronous work. A resolver answer that
  arrives after an internal redirect (for example `post_action` after a client
  abort) must not write into the old ctx, nor into the new one. That is why
  FCrDNS state lives in a job object owned by the request pool, and why a
  handler acts only after the ownership check passes
  (`modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_rdns_owned`).
  The pool cleanup cancels whatever lookup is still outstanding
  (`modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_rdns_cleanup`).
- One documented, accepted leak: if `ngx_resolve_addr()` fails on its
  coalesced-query timer-allocation path, that resolver ctx is neither freed nor
  queued, and it cannot be told apart from the paths that freed it. Freeing it
  would double-free elsewhere, so it is left alone
  (`modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_rdns_verify`).
- nanolibloc `location.db` network-leaf entry is 12 bytes; flags (anycast etc.) at byte offset 8 (not 2).
- nginx pool lifetime: `r->pool` freed at request end, `c->pool` at connection end; cross-request state needs the shared-memory slab.
