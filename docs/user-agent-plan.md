---
name: user-agent-plan
type: adr
status: draft
title: Implementation Plan — UA Descriptive Parser + JA4/UA Spoof Detection
description: Decision record for the descriptive UA parser ($waf_ua_* variables) and the JA4/UA spoof signal.
sources:
  - modules/ngx_http_heavybag/src/heavybag_ua_parse.c
  - modules/ngx_http_heavybag/src/heavybag_ua_parse.h
  - modules/ngx_http_heavybag/src/heavybag_ja4.c
  - modules/ngx_http_heavybag/lists/ja4.list
verified:
  commit: c53d11d
  date: 2026-12-07
links:
  - overview
  - threat-intel-sources
---
# Implementation Plan: User-Agent Descriptive Parser + JA4/UA Spoof Detection for heavybag

## Requirements Summary

Port the standalone Lua User-Agent parser (`user-agent.lua`) into the heavybag C module
(`modules/ngx_http_heavybag`) and expose its output as five read-only nginx variables:

| Variable | Type | Meaning |
|---|---|---|
| `$waf_ua_browser` | string | Browser/client identifier (`chrome`, `firefox`, `safari`, `curl`, `headlesschrome`, …) |
| `$waf_ua_browser_version` | string | Version token extracted from the UA (major-only reliable for Chromium) |
| `$waf_ua_category` | string | `mobile` / `tablet` / `pc` / `tv` / `console` / `unknown`, **overridden** by threat class `scanner` / `ai-crawler` / `crawler` / `bot` when the existing threat classifier matched |
| `$waf_ua_vendor` | string | `apple` / `google` / `microsoft` / `mozilla` / `yandex` / … |
| `$waf_ua_is_spoofed` | string `"0"`/`"1"` | UA↔JA4 family contradiction (primary) OR verified-bot CIDR mismatch (reinforcement) |

The module **only produces data**. It introduces **no new blocking decisions**. Downstream
nginx configuration consumes the variables and decides what to do (log, `map`, `return 403`,
rate-limit keys, etc.).

### Success Criteria

- [ ] All five variables resolve in `nginx.conf` (`log_format`, `map`, `if`, `add_header`) and return the parsed values.
- [ ] `$waf_ua_browser` / `$waf_ua_browser_version` / `$waf_ua_vendor` match the reference Lua parser output for a fixture corpus of real UAs (the C port is behaviour-compatible with the **fixed** Lua, see Step 9).
- [ ] `$waf_ua_category` returns the device class for human UAs and the threat label (`scanner`/`ai-crawler`/`crawler`/`bot`) when `ctx->ua` is a bot class.
- [ ] `$waf_ua_is_spoofed` returns `"1"` for: (a) a TLS request whose JA4 family contradicts the UA browser family; (b) any request (HTTP or HTTPS) whose UA claims a verified-bot vendor but whose client IP is outside that vendor's verified CIDR. Returns `"0"`/not_found otherwise.
- [ ] The enriched `lists/*.list` files load at config time without PCRE2 compile errors.
- [ ] `lists/ja4.list` loads, maps known fingerprints to coarse families, and ambiguous fingerprints resolve to `unknown` (no false-positive spoof).
- [ ] `user-agent.lua` is corrected (3 bugs) and remains a valid behavioural oracle.
- [ ] Existing `$waf_type` / fake-bot / reputation behaviour is unchanged (no regression).
- [ ] Module builds via the existing `config` + `./configure` + `cmake --build --target heavybag_module` flow.

### Scope

**In Scope:**
- New C file `src/heavybag_ua_parse.c` + `src/heavybag_ua_parse.h` implementing the descriptive parser (substring chain, 1:1 with the Lua priority order, 3 bugs fixed).
- New enums for browser / os / device-category / vendor / TLS-family in `ngx_http_heavybag.h`.
- New `ngx_http_heavybag_ctx_t` fields + `ua_parsed:1` lazy guard.
- Copying the JA4 string from SSL ex-data into the request ctx at preaccess time.
- New `lists/ja4.list` (JA4 fingerprint → coarse family) + a dedicated key→value loader.
- `is_spoofed` computation (JA4-family vs UA-family + verified-bot CIDR reinforcement).
- Five new nginx variable getters + registration.
- Enrichment of `lists/ai-crawler.list`, `lists/crawler.list`, `lists/bot.list`, `lists/scanner-ua.list` with the curated 2026 token set (A1).
- New browser/OS tokens in the parser (DuckDuckGo, Whale, UCBrowser, HuaweiBrowser, OPRGX; HarmonyOS).
- Bug fixes in `user-agent.lua` (reference oracle).
- `config` build wiring + reconfigure.
- ctest.h unit tests for the parser, the JA4 family mapping, and the spoof matrix.

**Out of Scope (documented as future):**
- Any blocking/`return`/rate-limit decision based on the new variables (left to nginx config).
- Parsing `Sec-CH-UA*` Client-Hint headers for accurate minor versions (UA reduction froze them).
- "Improbable" UA-internal combinations (e.g. Safari on Windows) as a spoof signal — these are *improbable*, not impossible; they are NOT folded into `is_spoofed`.
- Full verbatim `ai.robots.txt/robots.json` (~180 entries) import — A1 uses a curated subset.
- Detecting Brave / Arc (they ship a Chrome-identical UA by design — undetectable server-side from UA).
- iPadOS-as-desktop-Safari and visionOS-as-Mac de-masquerading (no reliable UA-only fix).
- Regenerating the AI-crawler list from the network at build time (self-contained build is a project constraint).

### Assumptions & Constraints

**Assumptions:**
- The Phase 0 definition research is complete (captured in this plan) and is the source for the curated token additions and the ja4db normalization rule.
- The descriptive parser runs lazily, guarded by a new `ua_parsed:1` bit, mirroring the existing `classified:1` pattern.
- JA4 family granularity is coarse: a single `chromium` family covers Chrome/Edge/Brave/Opera/Vivaldi/Samsung/YaBrowser, because their TLS fingerprints are near-identical.
- The ja4db import is committed as a generated `lists/ja4.list`; the import/normalization is a one-time offline step re-runnable when the DB updates. (Re-checked 2026-11-04: the public export the generator reads has been frozen since 2026-05-15 because JA4DB is no longer open source, so a re-run reproduces the existing table; `modules/ngx_http_heavybag/tools/regen-ja4-list.py`, [[threat-intel-sources]] §7.1. Since 2026-12 the generator also reads the committed `modules/ngx_http_heavybag/tools/ja4-curated.csv` of hand-measured newer browser releases, [[threat-intel-sources]] §7.4.)

**Constraints:**
- **No Docker, no external CLI dependency, no network access at build time** (project rule). The ja4db import is performed offline and the result committed.
- **No libloc / `location` CLI** — geo/ASN already handled by the embedded nanolibloc reader; not touched here.
- Adding a new `.c` file requires editing `modules/ngx_http_heavybag/config` (`heavybag_srcs`+`heavybag_deps`) and **re-running nginx `./configure`** before `cmake --build`.
- After re-running `./configure`, `touch` the OpenSSL `ssl.h` before `make` to avoid a doomed full OpenSSL rebuild (known build trap).
- Match existing module code style (tab indentation, snake_case, early returns, nginx `ngx_*` idioms).

### Non-Functional Requirements
- **Performance**: parser is an ordered substring chain over the UA string (no regex, no allocation for the descriptive fields — values point at static literals or are sliced in place). JA4 lookup is O(1)/O(log n) via a config-time-built hash/sorted table. Parsing is lazy and cached per request.
- **Security**: read-only feature; the UA is never copied into a writable buffer, never used to build a command/path/query. The JA4 list is config-data only. Output safety is **by construction**: four of the five variables are static enum-table strings, and `ua_version` is charset-restricted to `[0-9A-Za-z._-]` at the source (Step 3) — so none can carry control-char/CRLF/quote injection into a downstream log or response-header sink. (Consumer-side escaping remains good practice as defense-in-depth, but is no longer load-bearing.)
  - **CIDR-signal trust boundary (CWE-290, documented limitation):** the `cidr_signal` half of `is_spoofed` matches against `ctx->client_sa`, which is X-Forwarded-For-derived. If XFF is honored from an untrusted hop, an attacker can forge a source IP inside a verified-bot CIDR and suppress the CIDR signal (false negative), or land outside it to force a false positive. This is **not a new risk** — the existing fake-bot block (fake-bot stage of `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_preaccess_handler`) shares the exact same trust boundary — and the `ja4_signal` (TLS-level, unforgeable via XFF) is the primary signal precisely for this reason. The plan does NOT widen XFF trust. Document that `cidr_signal` is only as trustworthy as the deployment's `set_real_ip_from` / trusted-proxy configuration; on plain HTTP with untrusted XFF, treat `is_spoofed` as advisory.
- **Scalability**: per-request cost is one substring scan + one JA4 hash lookup; all tables are shared, immutable, config-time structures.

## Architecture Analysis

### Existing UA threat layer (do NOT duplicate)
- `ngx_http_heavybag_ua_e` enum — `modules/ngx_http_heavybag/src/ngx_http_heavybag.h:ngx_http_heavybag_ua_e`:
  `HEAVYBAG_UA_SCANNER=0, HEAVYBAG_UA_AI_CRAWLER, HEAVYBAG_UA_CRAWLER, HEAVYBAG_UA_BOT, HEAVYBAG_UA_LIST_MAX(=4), HEAVYBAG_UA_REGULAR(=4), HEAVYBAG_UA_EMPTY, HEAVYBAG_UA_MAX(=6)`.
- `ngx_http_heavybag_ua_classify()` — `modules/ngx_http_heavybag/src/heavybag_match.c:ngx_http_heavybag_ua_classify`: reads `r->headers_in.user_agent->value` (no copy), iterates `wlcf->ua_re[0..HEAVYBAG_UA_LIST_MAX)` in enum priority order, `ngx_regex_exec()` boolean match, stores into `ctx->ua`, sets `ctx->classified=1`.
- 4 compiled PCRE2 buckets from `lists/scanner-ua.list`, `lists/ai-crawler.list`, `lists/crawler.list`, `lists/bot.list` (CASELESS alternation, one regex per category).
- `$waf_type` getter — `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_type_variable` — already exposes `ctx->ua` via a static `heavybag_type_str[]` table.
- Fake-bot block — fake-bot stage of `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_preaccess_handler`: when `ctx->ua` ∈ {CRAWLER, AI_CRAWLER} and the per-class verified CIDR list is configured and `ngx_cidr_match(sa, verified_bot_cidrs[ctx->ua]) != NGX_OK` → 403 `HEAVYBAG_REASON_FAKE_BOT`. The canonical client addr is `ctx->client_sa` (resolved POST_READ, `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_postread_handler`; today via the lazy resolver `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_client_sa`).

The new descriptive parser is a **second, independent layer**. `$waf_ua_category` reuses the threat result (overriding device class), but browser/version/vendor are new.

### Request context (extend here)
`ngx_http_heavybag_ctx_t` — `modules/ngx_http_heavybag/src/ngx_http_heavybag.h:ngx_http_heavybag_ctx_t` — flat struct, `ngx_pcalloc`'d (zero = "unknown"):
At plan time it held the spoof flags (`spoof_swap`, `spoof_done`), `classified`,
`spoof_body`, the canonical `client_sa` / `client_socklen`, the `ua` class (`$waf_type`),
the stats verdict fields (`geo_done`, `verdict_set`, `country[2]`, `reason`) and the cached
ASN (`asn_done`, `asn`).
Allocation sites at plan time: POST_READ and PREACCESS (guarded `ctx==NULL`); each getter lazily allocs too. Today all of them go through one helper, `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_get_ctx`.

### Variable registration (imperative, extend here)
`ngx_http_heavybag_preconfiguration()` — `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_preconfiguration` — at plan time five `ngx_http_add_variable(cf, &name, NGX_HTTP_VAR_NOCACHEABLE)` calls, each sets `var->get_handler`. **No array.** Installed at `ngx_http_heavybag_module_ctx.preconfiguration` (`modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_module_ctx`). Add five more calls here.

### JA4 (read for `is_spoofed`)
- JA4 string = 36-char `t13d1516h2_8daaf6152771_e5627efa2ab1`; `HEAVYBAG_JA4_LEN`=37 (`modules/ngx_http_heavybag/src/heavybag_ja4.h:HEAVYBAG_JA4_LEN`). The ClientHello callback calls `ngx_http_heavybag_ja4_compute()` (`modules/ngx_http_heavybag/src/heavybag_ja4.c:ngx_http_heavybag_ja4_compute`), which wraps `ngx_http_heavybag_ja4_build()` (`modules/ngx_http_heavybag/src/heavybag_ja4.c:ngx_http_heavybag_ja4_build`).
- Computed in the ClientHello callback `ngx_http_heavybag_ja4_client_hello_cb` (`modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_ja4_client_hello_cb`), stored on the SSL connection via `SSL_set_ex_data(ssl_conn, ngx_http_heavybag_ja4_ssl_index, ja4)` — **NOT in ctx**. Index: `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_ja4_ssl_index`.
- The ClientHello callback runs **before** all nginx phase handlers, so the JA4 is available at PREACCESS.
- `$waf_ja4_hash` getter reads it back: `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_ja4_variable` (through `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_ja4_fetch`) via `SSL_get_ex_data(ssl_conn, ngx_http_heavybag_ja4_ssl_index)`.
- JA4 is a **purely opaque hash** — no semantic decoding, no known-fingerprint table anywhere in code or `lists/`. We add the table (`lists/ja4.list`).

### Build wiring
`modules/ngx_http_heavybag/config` — `modules/ngx_http_heavybag/config:heavybag_deps` (headers) and `modules/ngx_http_heavybag/config:heavybag_srcs` (sources). No module-local `CMakeLists.txt`; the top-level `CMakeLists.txt` passes `--add-dynamic-module=.../modules/ngx_http_heavybag`, and its `heavybag_module` target copies the built `ngx_http_heavybag_module.so` to the sandbox.

## Captured Information (for implementation phase)

### File Locations
| Purpose | File Path | Location/Line |
|---------|-----------|---------------|
| New enums (browser/os/category/vendor/tls-family) | `src/ngx_http_heavybag.h` | After `modules/ngx_http_heavybag/src/ngx_http_heavybag.h:ngx_http_heavybag_ua_e` |
| ctx new fields + `ua_parsed:1` + `ja4` | `src/ngx_http_heavybag.h` | Inside `modules/ngx_http_heavybag/src/ngx_http_heavybag.h:ngx_http_heavybag_ctx_t` |
| Parser implementation | `src/heavybag_ua_parse.c` | **new file** |
| Parser API | `src/heavybag_ua_parse.h` | **new file** |
| JA4 list loader (`ja4.list` → table) | `src/heavybag_match.c` | Near `modules/ngx_http_heavybag/src/heavybag_match.c:ngx_http_heavybag_ua_list_compile` |
| JA4 list directive setter | `src/ngx_http_heavybag_module.c` | Near `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_set_ua_list` + commands table |
| Copy JA4 ex-data → ctx | `src/ngx_http_heavybag_module.c` | `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_preaccess_handler`, after the `ua_classify` call |
| `is_spoofed` computation | `src/heavybag_ua_parse.c` | New `ngx_http_heavybag_ua_spoof_eval()` |
| 5 variable getters | `src/ngx_http_heavybag_module.c` | After the existing getters (e.g. `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_ja4_variable`) |
| 5 `add_variable` calls | `src/ngx_http_heavybag_module.c` | In `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_preconfiguration` |
| Build wiring | `modules/ngx_http_heavybag/config` | `modules/ngx_http_heavybag/config:heavybag_srcs`, `modules/ngx_http_heavybag/config:heavybag_deps` |
| Curated token enrichment | `modules/ngx_http_heavybag/lists/{ai-crawler,crawler,bot,scanner-ua}.list` | append |
| JA4 seed data | `modules/ngx_http_heavybag/lists/ja4.list` | **new file** |
| Reference oracle fix | `user-agent.lua` | lines 121, 352, 419-427 |
| Unit tests | `modules/ngx_http_heavybag/tests/unit/` (alongside `test-ja4.c`) | new test file `test_heavybag_ua_parse.c`, registered with the existing ctest harness |

### Imports/Includes (parser .c)
`ngx_config.h`, `ngx_core.h` (`ngx_str_t`, `ngx_strlcasestrn`, `ngx_pnalloc`), `ngx_http.h`
(`ngx_http_request_t`), `ngx_http_heavybag.h` (enums, ctx, loc conf) and the parser's own
`heavybag_ua_parse.h`.

### Type Definitions (NEW — planned for `ngx_http_heavybag.h`)
Five enums, each with `UNKNOWN = 0` so a `ngx_pcalloc`'d ctx defaults correctly and a
terminating `_MAX`; the values double as stable string-table indices.
- **Browser:** MSIE, Edge, Firefox, Chrome, YaBrowser, Safari, Samsung, Xiaomi, Opera,
  Sleipnir, Vivaldi, Android browser, Silk, curl, wget, ffmpeg, AppleCoreMedia, libmpv.
  The 2026 additions are DuckDuckGo, Whale, UC, Huawei, Opera GX, HeadlessChrome, Python,
  Go http, Java and OkHttp.
- **OS:** Windows, the Apple family, Android, Linux, BSD, ChromeOS, the Xbox / PlayStation /
  Nintendo consoles, InetTV, BlackBerry, watchOS, webOS, Windows Phone, and HarmonyOS. The
  HarmonyOS check must run BEFORE the Android fallback.
- **Category:** mobile, tablet, pc, tv, console, plus the threat classes scanner /
  ai-crawler / crawler / bot, which are taken over from `ctx->ua`.
- **Vendor:** Apple, Mozilla, Google, Microsoft, Opera, Samsung, Xiaomi, MegaIndex, Yahoo,
  Baidu, Yandex, Facebook, DuckDuckGo, Pinterest, Alexa, Twitter, Huawei, Naver.
- **TLS family:** chromium (JA4 cannot split Chromium variants), firefox, safari, tool
  (curl, go, python, java, okhttp, wget, ...) and bot.

They shipped in their own header, not in `ngx_http_heavybag.h`:
`modules/ngx_http_heavybag/src/ngx_http_heavybag_ua_enums.h:ngx_http_heavybag_ua_browser_e`,
`modules/ngx_http_heavybag/src/ngx_http_heavybag_ua_enums.h:ngx_http_heavybag_ua_os_e`,
`modules/ngx_http_heavybag/src/ngx_http_heavybag_ua_enums.h:ngx_http_heavybag_ua_category_e`,
`modules/ngx_http_heavybag/src/ngx_http_heavybag_ua_enums.h:ngx_http_heavybag_ua_vendor_e`,
`modules/ngx_http_heavybag/src/ngx_http_heavybag_ua_enums.h:ngx_http_heavybag_tls_family_e`.

### ctx additions (in `ngx_http_heavybag_ctx_t`)
- the lazy descriptive parse: `ua_parsed:1` plus browser, OS, category and vendor enums;
- `ua_version`, a slice into `r->headers_in.user_agent->value` (NOT copied);
- the spoof bits `spoof_evaluated:1` and `is_spoofed:1`;
- `ja4`, an `ngx_str_t` taken from the SSL ex-data at PREACCESS (len 0 means no TLS).

See `modules/ngx_http_heavybag/src/ngx_http_heavybag.h:ngx_http_heavybag_ctx_t`.

### Parser API (`heavybag_ua_parse.h`)
Two lazy entry points, both taking the request, the loc conf and the ctx:
```c
void ngx_http_heavybag_ua_parse(ngx_http_request_t *r,
    ngx_http_heavybag_loc_conf_t *wlcf, ngx_http_heavybag_ctx_t *ctx);
void ngx_http_heavybag_ua_spoof_eval(ngx_http_request_t *r,
    ngx_http_heavybag_loc_conf_t *wlcf, ngx_http_heavybag_ctx_t *ctx);
```
- `ua_parse` fills browser / OS / category / vendor / version, and is a no-op once
  `ua_parsed` is set. It classifies the UA first if needed, so the category can take over
  the threat label.
- `ua_spoof_eval` sets `is_spoofed`, lazily via `spoof_evaluated`.

Alongside them: string-table accessors for browser, category and vendor; the JA4 → TLS
family lookup over the loaded `ja4.list`; and the UA browser → expected TLS family map.
They shipped as `modules/ngx_http_heavybag/src/heavybag_ua_parse.h:ngx_http_heavybag_ua_parse`,
`modules/ngx_http_heavybag/src/heavybag_ua_parse.h:ngx_http_heavybag_ua_spoof_eval`,
`modules/ngx_http_heavybag/src/heavybag_ua_parse.h:ngx_http_heavybag_browser_str`,
`modules/ngx_http_heavybag/src/heavybag_ua_parse.h:ngx_http_heavybag_ja4_family` and
`modules/ngx_http_heavybag/src/heavybag_ua_parse.h:ngx_http_heavybag_ua_expected_tls_family`.

### Reference Implementation (existing getter pattern to copy — `$waf_type`, `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_type_variable`)
```c
static ngx_int_t ngx_http_heavybag_type_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
```
Get or allocate the request ctx, classify the UA lazily if `ctx->classified` is not set,
then point `v` at the static string-table entry with `valid=1`, `no_cacheable=1` and
`not_found=0`. No copy is made.

### Integer-rendered-as-string pattern (existing `$waf_asn`, `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_asn_variable`)
Allocate `NGX_INT32_LEN` bytes from `r->pool` with `ngx_pnalloc`, render with `ngx_sprintf`
`%uD`, and set `v->len` / `v->data` with the same three flags as above.

### not_found pattern (existing `$waf_country` absent case)
```c
    v->valid = 0; v->no_cacheable = 1; v->not_found = 1;
    return NGX_OK;
```

### JA4 read-back pattern (existing `$waf_ja4_hash` getter, `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_ja4_variable`)
On a TLS connection, read `SSL_get_ex_data(ssl_conn, ngx_http_heavybag_ja4_ssl_index)`. NULL
(or no TLS) means `not_found`; otherwise the `ngx_str_t` holds the 36-char hash. The shipped
read lives in `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_ja4_fetch`,
inside `#if (NGX_HTTP_SSL)`.
> Note: `ngx_http_heavybag_ja4_ssl_index` is `static` in `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_ja4_ssl_index`. The PREACCESS copy into `ctx->ja4` should be done in that file (where the index is visible), then `heavybag_ua_parse.c` reads `ctx->ja4`.

### UA list loader to mirror for the JA4 loader (`modules/ngx_http_heavybag/src/heavybag_match.c:ngx_http_heavybag_ua_list_compile`)
Reads the file via `ngx_http_heavybag_read_file`, iterates lines via `ngx_http_heavybag_next_line` (strips `#` comments / blanks / whitespace). For UA lists it compiles a PCRE2 alternation. **The JA4 loader differs**: each line is `"<ja4> <family>"`; parse into a key→value table (see Step 4).

### Build System Entry (append to `modules/ngx_http_heavybag/config`)
Add `$ngx_addon_dir/src/heavybag_ua_parse.h` to `heavybag_deps` after `src/heavybag_ja4.h`,
and `$ngx_addon_dir/src/heavybag_ua_parse.c` to `heavybag_srcs` after `src/heavybag_ja4.c`.
> **Quote/continuation mechanics:** the last entry of each list at plan time (`...heavybag_ja4.h"` in `modules/ngx_http_heavybag/config:heavybag_deps` and `...heavybag_ja4.c"` in `modules/ngx_http_heavybag/config:heavybag_srcs`) terminates with a closing `"`. To append, change that trailing `"` into ` \` (line continuation) and put the closing `"` on the new final line. Pasting the snippet literally without fixing the quote would break the shell variable.

## Phase 0 — Definition Research Results (curated for A1 + B2)

These are the curated additions from the 2026 research sweep. Match **case-insensitively**
(the existing lists compile with `NGX_REGEX_CASELESS`). Entries the lists already contain are
omitted. During implementation, re-check current membership of each list before appending to
avoid duplicates.

### `lists/ai-crawler.list` — ADD (high-signal subset)
```
ChatGPT\ Agent           # OpenAI agent (note literal space)
Claude-Web               # Anthropic legacy
Claude-SearchBot         # Anthropic
Claude-Code              # Anthropic coding agent
GoogleOther              # Google
GoogleOther-Image
GoogleOther-Video
Google-CloudVertexBot
meta-externalfetcher     # Meta
FacebookBot              # Meta (distinct from facebookexternalhit)
TikTokSpider             # ByteDance
bedrockbot               # Amazon
Perplexity-User          # Perplexity
ImagesiftBot
omgili
omgilibot
Webzio-Extended
Timpibot
DuckAssistBot            # DuckDuckGo
Bravebot                 # Brave SEARCH crawler (NOT the browser)
DeepSeekBot
MistralAI-User
PanguBot                 # Huawei
AI2Bot
FirecrawlAgent
ApifyBot
ExaBot
PhindBot
kagi-fetcher
```
(Existing: `GPTBot`, `OAI-SearchBot`, `ChatGPT-User`, `ClaudeBot`, `anthropic-ai`, `Claude-User`, `CCBot`, `Bytespider`, `Google-Extended`, `PerplexityBot`, `Amazonbot`, `meta-externalagent`, `Applebot-Extended`, `cohere-ai`, `Diffbot`, `YouBot`.)

### `lists/crawler.list` — ADD
```
Googlebot-Image
Googlebot-Video
Google-InspectionTool
SemanticScholarBot
```
(Existing: `Googlebot`, `bingbot`, `Slurp`, `Baiduspider`, `YandexBot`, `DuckDuckBot`, `Applebot`, `Sogou`, `PetalBot`, `SeznamBot`, `archive\.org_bot`, `heritrix`.)

### `lists/bot.list` — ADD
```
hey/                     # load tester (was Lua 'benchmark' category)
WhatsApp                 # Meta link preview
Pinterestbot
StatusCake
Site24x7
Chrome-Lighthouse
python-httpx
aiohttp
Python-urllib
GuzzleHttp
node-fetch
undici
reqwest
```
(Existing: `facebookexternalhit`, `Twitterbot`, `LinkedInBot`, `Slackbot`, `Discordbot`, `TelegramBot`, `redditbot`, `AhrefsBot`, `SemrushBot`, `MJ12bot`, `dotbot`, `UptimeRobot`, `Pingdom`, `Feedly`, `python-requests`, `Go-http-client`, `curl/`, `^Java/`, `okhttp`, `axios`, `Scrapy`, `libwww-perl`, `Wget`, `Apache-HttpClient`.)

### `lists/scanner-ua.list` — ADD
```
Censys
CensysInspect
Shodan
InternetMeasurement      # Driftnet
Expanse                  # Palo Alto
l9explore
l9tcpid
```
(Existing: `sqlmap`, `nikto`, `nmap`, `masscan`, `zgrab`, `nuclei`, `dirbuster`, `gobuster`, `wpscan`, `acunetix`, `nessus`, `netsparker`, `fimap`, `hydra`, `arachni`, `dirsearch`, `openvas`.)

### Parser browser/OS/vendor token additions (in `heavybag_ua_parse.c`)
| UA substring | browser enum | vendor | note |
|---|---|---|---|
| `Ddg/` or `DuckDuckGo/` | `HEAVYBAG_BROWSER_DUCKDUCKGO` | `HEAVYBAG_VENDOR_DUCKDUCKGO` | iOS/Android app token |
| `Whale/` | `HEAVYBAG_BROWSER_WHALE` | `HEAVYBAG_VENDOR_NAVER` | |
| `UCBrowser/` | `HEAVYBAG_BROWSER_UCBROWSER` | — | |
| `HuaweiBrowser/` | `HEAVYBAG_BROWSER_HUAWEIBROWSER` | `HEAVYBAG_VENDOR_HUAWEI` | |
| `OPRGX/` | `HEAVYBAG_BROWSER_OPERAGX` | `HEAVYBAG_VENDOR_OPERA` | appears alongside `OPR/` |
| `HeadlessChrome/` | `HEAVYBAG_BROWSER_HEADLESSCHROME` | `HEAVYBAG_VENDOR_GOOGLE` | automation signal; check BEFORE `Chrome/` |
| `python-requests/` `python-httpx` `aiohttp` | `HEAVYBAG_BROWSER_PYTHON` | — | |
| `Go-http-client/` | `HEAVYBAG_BROWSER_GOHTTP` | — | |
| `Java/` | `HEAVYBAG_BROWSER_JAVA` | — | |
| `okhttp/` | `HEAVYBAG_BROWSER_OKHTTP` | — | |
| `HarmonyOS` | (os) `HEAVYBAG_OS_HARMONYOS` | `HEAVYBAG_VENDOR_HUAWEI` | match BEFORE `Android` fallback |

> **Brave / Arc:** ship a Chrome-identical UA by design → classified as `chrome`. Add a code comment in `try_browser` so nobody adds a `Brave`/`Arc` matcher expecting hits.
> **iPadOS / visionOS:** report a Macintosh/Safari UA (desktop masquerade); will be classified as `macos`/`safari`. Documented known limitation; no UA-only fix.
> **Ordering caveat:** `HeadlessChrome/` must be tested before `Chrome/`; `YaBrowser/` (and `OPRGX/`/`OPR/`, `Edg/`, `SamsungBrowser/`, `Vivaldi/` — all carry `Chrome/`) must be tested before `Chrome/`; and `HarmonyOS` before the `Android` branch, to avoid the generic match winning first. **Do NOT mirror the dead Lua order at `user-agent.lua:121`** — there `Chrome/` (`:119`) wins before the `YaBrowser/` branch, so YaBrowser is never detected. The C port has a `HEAVYBAG_BROWSER_YABROWSER` enum and intends to detect it, so it must check the Chromium-derivative tokens before the bare `Chrome/`.

### ja4db normalization rule (B2 — for generating `lists/ja4.list`)
Offline one-time step (committed result, no build-time network):
1. Obtain the public ja4db dump (ja4db.com / FoxIO `ja4db`).
2. For each record, map its `application`/`library` to a coarse family:
   - Chrome, Chromium, Edge, Brave, Opera, Vivaldi, Samsung Internet, Yandex → `chromium`
   - Firefox, Tor Browser, Mozilla → `firefox`
   - Safari, WebKit (Apple) → `safari`
   - curl, libcurl, wget, Go, Go-http-client, Python, requests, urllib, aiohttp, Java, okhttp, OpenSSL s_client, Node, axios, reqwest → `tool`
   - Named crawlers/automation (Googlebot, bots, scanners) → `bot`
3. **Conflict resolution:** if a single JA4 maps to more than one family across records → emit `unknown` (so it can never trigger a false-positive spoof).
4. Output one line per fingerprint: `<ja4> <family>` into `lists/ja4.list`.

## Alternative Approaches Evaluated

### Option 1: Port to C as a substring chain (RECOMMENDED)
**Pros:** runs in the hot path with zero new runtime deps; substring-only (no PCRE2 needed for the descriptive parse) → fast and allocation-free; integrates with the existing ctx/variable/lists machinery; lets `is_spoofed` combine UA + JA4 + CIDR which a log-time tool cannot.
**Cons:** re-implements the Lua logic in C (mitigated: the fixed Lua stays as a behavioural oracle for tests).

### Option 2: Keep the parser in Lua, call it from nginx via lua-nginx-module
**Pros:** reuse the existing Lua verbatim.
**Cons:** the module does **not** link lua-nginx-module; adding it is a heavy new dependency for a hot-path classifier; cannot cleanly share the C-side JA4/CIDR state. **Rejected.**

### Option 3: Express the descriptive parse as PCRE2 buckets like the threat lists
**Pros:** reuses `ngx_http_heavybag_compile_bucket`.
**Cons:** the Lua is ordered substring matching with version extraction — regex is overkill, slower, and version slicing doesn't fit the boolean bucket model. **Rejected.**

### Recommended Approach: Option 1
A new `heavybag_ua_parse.c` implementing an ordered substring chain (1:1 with the fixed Lua priority order) using `ngx_strlcasestrn`/`ngx_strstrn`, plus a coarse JA4-family table loaded from `lists/ja4.list`, plus `is_spoofed` evaluation. Values are static-literal/sliced (no copy). `$waf_ua_category` reuses `ctx->ua`.

## Implementation Strategy

### Data Model / API Changes
- New enums + ctx fields (additive; `ngx_pcalloc` zero-init keeps "unknown" default).
- New `lists/ja4.list` + a `waf_ja4_list` directive to point at it (mirrors the `waf_*_ua_list` directive family).
- Five new nginx variables (additive; no change to existing variables/behaviour).

### Backwards Compatibility & Migration
- Purely additive. Existing `$waf_type`, fake-bot, reputation, JA4-hash behaviour untouched.
- If `lists/ja4.list` / `waf_ja4_list` is not configured, `$waf_ua_is_spoofed` falls back to the CIDR-only signal (TLS family lookup yields `unknown` → no JA4 trigger). No hard failure.
- New variables simply do not appear unless referenced — no config break for existing deployments.

### New Dependencies
None. No new libraries. Only the generated `lists/ja4.list` is committed; the ja4db source data is fetched by hand at regeneration time (`modules/ngx_http_heavybag/tools/regen-ja4-list.py` documents the `curl` refresh steps) and is not kept in the repo. The build itself never fetches anything.

### Configuration Changes
- New directive `waf_ja4_list <path>;` (loc/srv level, same scope as the other list directives) to load `lists/ja4.list`.
- No new env vars, no feature flag (the feature is inert until a variable is referenced and/or the list is configured).

## Step-by-Step Implementation Plan

1. **Enums** — add the five enums (`ngx_http_heavybag_ua_browser_e`, `_os_e`, `_category_e`, `_vendor_e`, `ngx_http_heavybag_tls_family_e`) in `src/ngx_http_heavybag.h` after `modules/ngx_http_heavybag/src/ngx_http_heavybag.h:ngx_http_heavybag_ua_e`. `UNKNOWN=0` for all.

2. **ctx fields** — add the descriptive fields + `ua_parsed:1`, `spoof_evaluated:1`, `is_spoofed:1`, `ja4` to `modules/ngx_http_heavybag/src/ngx_http_heavybag.h:ngx_http_heavybag_ctx_t`. No alloc-site changes needed (flat struct).

3. **Parser file** — create `src/heavybag_ua_parse.{c,h}`:
   - `ngx_http_heavybag_ua_parse()`: read `r->headers_in.user_agent`; if empty → all UNKNOWN. Implement `try_os` → `try_browser(os)` → device-class, **1:1 with the fixed Lua order** (but respect the ordering caveats below), using **`ngx_strlcasestrn(s, last, token, n-1)` with an explicit `last = value.data + value.len`** for bounded scanning (note the nginx `n-1` convention: pass `sizeof("Token") - 2`, i.e. token length minus 1, NOT the raw length). **Note:** `ngx_strstrn` is NOT length-bounded (no `last` arg — it relies on `s1` being NUL-terminated); header values *are* NUL-terminated so it is safe in practice, but prefer `ngx_strlcasestrn` and never pass a non-header (non-NUL-terminated) buffer to `ngx_strstrn`, and never rely on it stopping at `value.len`. Extract version by locating the token and slicing **until the first byte not in the conservative version charset `[0-9A-Za-z._-]`** (in-place `ngx_str_t`, no copy), bounded by `value.data + value.len`. **This charset restriction is a security control, not cosmetic:** `ua_version` is the only one of the five variables that exposes raw attacker-controlled UA bytes (the other four are static enum-table strings), so terminating at the first non-version byte neutralizes control-char / CR / LF / `"` injection at the source, making all five variables safe-by-construction regardless of how a downstream config logs or reflects them. (Real version tokens are `[0-9A-Za-z._-]` only — e.g. `120.0.0.0`, `17.4.1` — so this loses no signal.) **`len` semantics:** on early termination set `ua_version.len` to the truncated length (distance from token-start to the first out-of-charset byte), NOT to the next space; a token consisting entirely of out-of-charset bytes yields `len 0` → the getter returns `not_found` (Step 7). Add an explicit test asserting the truncated `len`. Apply the 3 bug fixes. Add the 2026 tokens (table above; respect ordering caveats). Then set `ua_category`: if `ctx->ua` ∈ {SCANNER,AI_CRAWLER,CRAWLER,BOT} → corresponding `HEAVYBAG_CAT_*` threat label; else the device class. Set `ua_parsed=1`.
   - String tables `heavybag_browser_str[]`, `heavybag_category_str[]`, `heavybag_vendor_str[]` + accessors.

4. **JA4 list loader** — in `src/heavybag_match.c`, add `ngx_http_heavybag_ja4_list_compile()` mirroring `ngx_http_heavybag_ua_list_compile` for file reading (reuses the file-static `modules/ngx_http_heavybag/src/heavybag_match.c:ngx_http_heavybag_read_file` / `modules/ngx_http_heavybag/src/heavybag_match.c:ngx_http_heavybag_next_line` — which is why the loader MUST live in `heavybag_match.c`), but parse each line as `"<ja4> <family>"` into a config-pool table. Store in `wlcf` (new field, e.g. `ngx_hash_t ja4_hash` built via `ngx_hash_init`, or a sorted `ngx_array_t` + bsearch). Add `ngx_http_heavybag_ja4_family()` lookup. **Directive wiring (follow the existing `verified_bot_list[]` / `sig_list[]` pattern exactly):**
   - Add the `wlcf` table field **and** a path-sentinel field for dup-guard + merge-inherit (mirror `verified_bot_list[]` in `modules/ngx_http_heavybag/src/ngx_http_heavybag.h:ngx_http_heavybag_loc_conf_t` and the dup-guard in `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_set_ua_list`).
   - Add the `waf_ja4_list` `ngx_command_t` entry to the commands array.
   - Add the directive setter near `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_set_ua_list`.
   - **Touch BOTH** `ngx_http_heavybag_create_loc_conf` (init the new field) **and** `ngx_http_heavybag_merge_loc_conf` (inherit-on-merge, mirroring how the other list buckets/CIDR lists are merged).

5. **Copy JA4 into ctx** — in the PREACCESS handler (`modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_preaccess_handler`, after the `ua_classify` call), if `r->connection->ssl`, read `SSL_get_ex_data(ssl_conn, ngx_http_heavybag_ja4_ssl_index)` and set `ctx->ja4` (point at the existing ex-data `ngx_str_t`, no copy). This file sees the `static` index.
   - **MANDATORY: wrap the read block in `#if (NGX_HTTP_SSL)`.** The index (`modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_ja4_ssl_index`) and every existing use (the getter, the ClientHello callback) are inside `#if (NGX_HTTP_SSL)`; an unguarded read breaks the no-SSL build. The `ngx_str_t ja4` ctx field itself stays unguarded (len 0 default = "no TLS").

6. **Spoof evaluation** — `ngx_http_heavybag_ua_spoof_eval()`:
   - **`ja4_signal`** is set when all of these hold: the connection has a JA4
     (`ctx->ja4.len > 0`); its `ja4.list` family is known; the family the parsed UA browser
     should present is known; and the two differ.
   - **`cidr_signal`** is set when the UA claims a verified-bot class (`ctx->ua` is CRAWLER or
     AI_CRAWLER and that class has a configured verified CIDR list) but the client address
     is outside that list.
   - `ctx->is_spoofed = ja4_signal || cidr_signal`.

   Shipped as `modules/ngx_http_heavybag/src/heavybag_ua_parse.c:ngx_http_heavybag_ua_spoof_eval`,
   which combines the two signals in `modules/ngx_http_heavybag/src/heavybag_ua_parse.c:ngx_http_heavybag_spoof_combine`.
   Reuse the exact CIDR check already in the fake-bot path of `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_preaccess_handler`. **Compute the client addr with the same NULL-fallback the handler used at plan time:** `sa = (ctx->client_sa != NULL) ? ctx->client_sa : r->connection->sockaddr` — do NOT pass `ctx->client_sa` raw to `ngx_cidr_match` (it is set in POST_READ, `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_postread_handler`, but a getter on a `waf off` path can run spoof eval before POST_READ, leaving it NULL → crash). Lazy via `spoof_evaluated`. **Plain HTTP:** `ctx->ja4.len==0` → only `cidr_signal`. **TLS:** both.

7. **Variable getters** — add 5 getters after the existing ones (e.g. after `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_ja4_variable`), copying the `$waf_type` pattern for the four string vars (point `v->data` at the static table or at `ctx->ua_version`), and the `"0"/"1"` static-literal pattern for `is_spoofed`. `browser_version` → `not_found` when len 0.

8. **Register variables** — add 5 `ngx_http_add_variable(cf, &name, NGX_HTTP_VAR_NOCACHEABLE)` calls in `modules/ngx_http_heavybag/src/ngx_http_heavybag_module.c:ngx_http_heavybag_preconfiguration`, each wiring its getter.

9. **Fix `user-agent.lua`** (reference oracle): line 352 `_oss.pad` → `_oss.ipad`; remove the dead duplicate `YaBrowser/` branch (line 121); add `browser_version = "unknown"` to the nil/empty return table (`:419-427`) for output-shape consistency. (Done in implementation phase; not during planning.)

10. **Enrich lists** — append the curated tokens (Phase 0 tables) to `ai-crawler.list`, `crawler.list`, `bot.list`, `scanner-ua.list` (re-check membership first). Generate `lists/ja4.list` from the ja4db dump per the normalization rule (offline, committed).

11. **Build wiring** — add `heavybag_ua_parse.c`/`.h` to `config` `heavybag_srcs`/`heavybag_deps`. Re-run nginx `./configure`, `touch` OpenSSL `ssl.h`, then `cmake --build --target heavybag_module`.

12. **Tests** — add ctest.h unit tests in `modules/ngx_http_heavybag/tests/unit/test_heavybag_ua_parse.c` and register it with the existing ctest harness (alongside `test-ja4.c`). See Testing Strategy.

13. **(Optional) status counters** — `heavybag_status.c` already has `http_ua[HEAVYBAG_UA_MAX]`; optionally add per-category/per-browser counters + a `spoofed` counter. Deferred unless requested.

## Error Handling & Edge Cases

### Error Scenarios
- **Missing/empty UA** → all descriptive fields UNKNOWN; `category` from `ctx->ua` (which becomes `HEAVYBAG_UA_EMPTY` → expose as `unknown` device class; default `unknown`). `is_spoofed` via CIDR only.
- **JA4 list not configured / file unreadable at config time** → config-time error for the bad path (consistent with other list directives); at runtime a missing table → `ja4_family` returns UNKNOWN → no JA4 spoof trigger (graceful).
- **JA4 present but not in table** → UNKNOWN family → no spoof trigger (avoids false positives).
- **`ngx_pnalloc` failure in a getter** → `return NGX_ERROR` (matches existing getters).

### Edge Cases
- **Plain HTTP** (`r->connection->ssl == NULL`) → `ctx->ja4.len = 0`; spoof = CIDR-only.
- **Ambiguous JA4** (multiple families) → normalized to `unknown` at list-generation time.
- **Chromium UA reduction** → `browser_version` minor/patch frozen `0.0.0`; only major reliable. Documented, not an error.
- **iPad/visionOS desktop masquerade**, **Brave/Arc** → classified as macOS/Safari resp. Chrome; documented limitation.
- **Bare `AppleWebKit/` without `Safari/`** → OS-gated (as built). Genuine Safari always sends `Safari/`; the only legitimate `Safari/`-less WebKit UAs are Apple WKWebView in-app browsers and Android webviews. So the bare arm yields `safari` only on an Apple OS (iPhone / iPad / iPod / macOS / watchOS) and `androidbrowser` on Android; on any other OS it is skipped and the remaining arms decide, normally `unknown`. A `Safari/`-carrying UA keeps its verdict on any OS `modules/ngx_http_heavybag/src/heavybag_ua_parse.c:heavybag_ua_try_browser`. This stops a truncated scanner UA such as `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36` from being labelled safari-on-Windows. Such a UA now has no expected TLS family, so it cannot trip the JA4 half of `is_spoofed` `modules/ngx_http_heavybag/src/heavybag_ua_parse.c:ngx_http_heavybag_ua_expected_tls_family`. Unit-netted by the `ua_webkit` suite in `modules/ngx_http_heavybag/tests/unit/test_heavybag_ua_parse.c`.
- **Version token at end of UA (no trailing space)** → slice to end of string (bounded by `value.data + value.len`).
- **Control chars / CRLF / quotes in the UA** → the four enum-backed variables are static strings (immune); `ua_version` is charset-restricted to `[0-9A-Za-z._-]` at the source (Step 3), so it cannot carry injection bytes into a log/header sink.

### Validation
- UA is treated as opaque bytes; only read, never executed/interpolated by the module.
- JA4 string length/charset is already validated by the JA4 builder; the lookup only compares bytes.

## Testing Strategy

### Unit Tests (ctest.h — new `test_heavybag_ua_parse.c`)
- Browser detection: one case per browser token (incl. new 2026 tokens) → assert `ua_browser` + `ua_version`.
- OS detection: Windows/macOS/iOS/Android/Linux/consoles/HarmonyOS; assert HarmonyOS wins over Android.
- Device category: mobile/tablet/pc/tv/console; assert threat-class override (feed a UA that the threat bucket matches → `category` == scanner/ai-crawler/crawler/bot).
- Vendor: Apple/Google/MS/Mozilla/Yandex/Huawei/Naver + crawler-vendor attribution.
- **Bug-fix regressions:** iPad Safari → vendor `apple` (was broken); nil/empty UA return shape includes `browser_version`.
- JA4 family mapping: known chromium/firefox/safari/tool fingerprints → correct family; ambiguous → unknown; absent → unknown.
- **Spoof matrix:** {HTTP, TLS} × {UA family == JA4 family, UA family != JA4 family, JA4 unknown} × {verified-vendor + CIDR hit/miss} → assert `is_spoofed`.

### Integration Tests
- Load the enriched lists + `lists/ja4.list` in a test nginx config; assert no config-time compile error.
- `log_format` referencing all five variables; assert they render.

### Manual Testing
- [ ] `curl -A 'Mozilla/5.0 ... Chrome/120.0.0.0 ...'` over HTTPS → `$waf_ua_browser=chrome`, `$waf_ua_is_spoofed=1` (curl's JA4 is a tool fingerprint, contradicting the Chrome UA).
- [ ] Real Chrome over HTTPS → `$waf_ua_browser=chrome`, `$waf_ua_is_spoofed=0` (matching JA4).
- [ ] `curl -A 'Googlebot/2.1 ...'` from a non-Google IP → `$waf_ua_is_spoofed=1` (CIDR), HTTP and HTTPS.
- [ ] Empty UA → all `unknown`, no crash.

### Security Testing
- [ ] Oversized / binary / control-char UA → parser bounds-safe (no overread; `ngx_strlcasestrn` with explicit `last`; never rely on `ngx_strstrn` stopping at `value.len`).
- [ ] **Injection: UA with embedded CR/LF/quote/control chars in a version-position token** → `$waf_ua_browser_version` is truncated at the first non-`[0-9A-Za-z._-]` byte → no injection bytes reach a `log_format` / `add_header` sink. Verify with a `log_format` + `add_header` referencing all five variables.
- [ ] **CIDR-signal XFF trust**: forged `X-Forwarded-For` does not flip `is_spoofed` unless XFF is configured as trusted — confirm `cidr_signal` follows the same trust boundary as the existing fake-bot block.

### Edge Case Testing
- [ ] UA with version token at end (no trailing space).
- [ ] iPad Safari (Mac UA) → macos/safari, documented.

## Monitoring & Observability

### Logging
- No new module logging in the hot path (parser is silent). Config-time: log the count of loaded `ja4.list` entries at `info` (mirrors other list loaders).
- Consumers log `$waf_ua_*` via `log_format` as they wish.

### Metrics/Telemetry
- Optional (deferred): extend `heavybag_status.c` shared counters with per-category or per-browser tallies and a `spoofed` counter.

### Debugging
- Config-time `info` log: "heavybag: loaded N ja4 fingerprints".
- The five variables themselves are the runtime debug surface.

## Documentation Updates Required

### Code Documentation
- [ ] Doxygen-style headers for the new public functions in `heavybag_ua_parse.h` (`@param`/`@return`).
- [ ] Comment on Brave/Arc undetectability and the UA-reduction version caveat in `try_browser`.
- [ ] Comment on the ja4db normalization rule at the top of `lists/ja4.list`.

### External Documentation
- [ ] Module README/usage: document the five variables, the `waf_ja4_list` directive, and the known limitations (iPad/visionOS/Brave/Arc, Chromium version freeze).
- [ ] Note that the module is data-only and the consumer decides actions.
- [ ] **Operator guidance (explicit sentence):** do NOT gate authentication/access decisions on `$waf_ua_is_spoofed` on plain-HTTP or untrusted-`X-Forwarded-For` deployments — the `cidr_signal` half is only trustworthy behind a correctly-configured `set_real_ip_from`/trusted-proxy; the `ja4_signal` (HTTPS-only) is the unforgeable half. Treat the variable as advisory.

### New Documentation
- [ ] Short note on regenerating `lists/ja4.list` from a ja4db dump (offline procedure + normalization mapping).

## Dependencies & Sequencing
- Steps 1→2 first (types). Step 3 depends on 1-2. Step 4 (JA4 loader) is independent of 3 and can be parallel. Step 5 (ctx copy) depends on 2. Step 6 (spoof) depends on 3,4,5. Steps 7-8 (vars) depend on 3,6. Step 9 (Lua) independent. Step 10 (lists) independent (but Step 6 testing needs `ja4.list`). Step 11 (build) after 3-8 files exist. Step 12 (tests) last.

## Potential Challenges
- **ja4db size & noise** → mitigated by coarse-family normalization + ambiguous→unknown.
- **Maintaining UA token freshness** → curated A1 subset is committed; documented refresh procedure.
- **JA4 family granularity** → Chromium variants share one family by design; `expected_tls_family` maps all Chromium browsers to `chromium` to avoid false mismatches.
- **PREACCESS JA4 timing** → confirmed: ClientHello callback runs before phase handlers, so `ctx->ja4` is populated in time.
- **Static `ngx_http_heavybag_ja4_ssl_index`** → the ctx copy must live in `ngx_http_heavybag_module.c`; `heavybag_ua_parse.c` only reads `ctx->ja4`.

## Critical Files for Implementation
- `src/ngx_http_heavybag.h` — new enums + ctx fields.
- `src/heavybag_ua_parse.c` / `.h` — **new** parser + spoof eval + string tables + JA4-family/expected-family helpers.
- `src/heavybag_match.c` — new `ngx_http_heavybag_ja4_list_compile` (+ optional `ja4_family` lookup).
- `src/ngx_http_heavybag_module.c` — PREACCESS JA4-copy, 5 getters, 5 `add_variable`, `waf_ja4_list` directive + `wlcf` field + merge.
- `modules/ngx_http_heavybag/config` — `heavybag_srcs` + `heavybag_deps`.
- `modules/ngx_http_heavybag/lists/{ai-crawler,crawler,bot,scanner-ua}.list` — curated additions.
- `modules/ngx_http_heavybag/lists/ja4.list` — **new** generated seed.
- `user-agent.lua` — 3 bug fixes (reference oracle).

## Post-Implementation Checklist
- [ ] All outputs in English
- [ ] Plan/docs follow English standards
- [ ] All tests passing (unit, integration, manual)
- [ ] Error handling tested (empty UA, no TLS, missing list, ambiguous JA4)
- [ ] Config-time logging in place
- [ ] Config-time list loads verified (no PCRE2 / parse errors)
- [ ] Documentation updated (variables, directive, limitations, ja4.list refresh)
- [ ] Performance: parser allocation-free for descriptive fields; JA4 lookup O(1)/O(log n)
- [ ] Security review completed (read-only feature; consumer-escaping note)
- [ ] No regression in `$waf_type` / fake-bot / reputation / JA4-hash
- [ ] Build via `config` + `./configure` (+ `touch` openssl ssl.h) + `cmake --build --target heavybag_module`
