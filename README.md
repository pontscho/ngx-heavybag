# ngx_http_heavybag_module — an nginx edge firewall

A lean, fast **edge firewall** for vanilla nginx, built as a dynamic C module
plus the stock `ngx_mail` proxy, sharing a single IP-reputation core. It is
*not* a heavy WAF — it is a slim edge filter: scanner path blocking,
User-Agent classification (the `$waf_type` variable), Apache fingerprint
spoofing, embedded nanolibloc geo/reputation filtering (block- **or** allow-list),
and HTTP + SMTP + stream (L4) protection driven by the same reputation engine.

It replaces a legacy `nginx-firewall.conf` (~130 location-based scanner
rules riddled with over-broad prefixes, unanchored substring matches, and
dead rules) with compiled, anchored, hot-reloadable rules.


## Goals & design constraints

- **Edge filtering, not deep inspection.** Block known scanner/bot paths,
  reject bad IP reputation early, and hide the server fingerprint.
- **HTTP/3 (QUIC) + 0-RTT** via native OpenSSL QUIC — this is why OpenSSL
  3.5.x is bundled (the host OpenSSL 3.0.2 is too old for native QUIC).
- **No shared writable state.** Deliberately *out of scope*: custom
  rate-limiting (stock `limit_req`/`limit_conn` suffice), Hyperscan (PCRE2
  with JIT is enough for ~130 rules), a MaxMind/libloc library dependency
  (the geo reader is an embedded nanolibloc adaptation, libc-only), request
  body inspection, dynamic auto-ban, and TLS fingerprint spoofing.
  **Consequence:** there is no slab, no rbtree, no shared memory. The geo
  database is read-only (shared across workers via fork copy-on-write),
  every list/pattern is resolved at configuration time, and workers are
  stateless with respect to each other.
- **One reputation engine, three heads.** The HTTP `PREACCESS` handler, the
  SMTP `auth_http` endpoint, and the stream (L4) `ACCESS` handler all call
  the *same* `ngx_http_heavybag_reputation_check()` on the client IP. The inputs
  live in a shared `ngx_heavybag_rep_conf_t` embedded in each head's config.


## Architecture

One `.so` carries **two** nginx modules (HTTP + stream) plus the mail
`auth_http` content handler. All three entry points ("heads") converge on the
*same* `reputation_check`; the HTTP head adds the request-aware layers (UA
classification, request-field signatures, UA parsing, JA4, fingerprint
spoofing) on top. The geo DB and the two shm zones are the only shared state.

```mermaid
flowchart TB
    subgraph ingress["Ingress"]
        H["HTTP / HTTPS / H3 client"]
        M["SMTP client (ngx_mail proxy)"]
        L["Raw TCP / UDP client"]
    end

    subgraph so["ngx_http_heavybag_module.so — one .so, two nginx modules + mail handler"]
        direction TB

        subgraph httph["HTTP head — ngx_http_heavybag_module"]
            direction TB
            PR["POST_READ<br/>canonical client IP (XFF from trusted_proxy)"]
            PA["PREACCESS (cheap → expensive)<br/>reputation → method → UA class → scanner/args/cookie/referer"]
            CT["CONTENT<br/>waf_status endpoint · mail auth_http"]
            FLT["header + body filter (process-wide)<br/>Server-token spoof · Apache error pages"]
            PR --> PA --> CT --> FLT
        end

        subgraph streamh["STREAM head — ngx_stream_heavybag_module"]
            SA["ACCESS<br/>peer-IP reputation (no XFF at L4)"]
        end

        REP{{"reputation_check — heavybag_reputation.c<br/>allow ▸ block ▸ geo-miss ▸ flag ▸ asn ▸ flag_cc ▸ country"}}

        subgraph httponly["HTTP-only request layers"]
            UA["UA classify + $waf_ua_* parse<br/>heavybag_match.c · heavybag_ua_parse.c"]
            SIG["scanner / args / cookie / referer<br/>PCRE2 action buckets — heavybag_match.c"]
            JA4["JA4 fingerprint + spoof signal<br/>heavybag_ja4.c · heavybag_spoof.c"]
        end
    end

    subgraph state["Shared / config-time state"]
        GEO[("location.db<br/>mmap RO + ECDSA P-521 verify<br/>heavybag_geo.c")]
        CIDR["allow / block / trusted-proxy CIDR<br/>verified-bot ranges"]
        RATEZ[["rate shm zone — heavybag_rate.c<br/>lock-free per-IP token bucket"]]
        STATZ[["stats shm zone — heavybag_status.c<br/>atomic counters"]]
    end

    H --> PR
    M --> CT
    L --> SA

    PA --> REP
    CT -- "auth_http only" --> REP
    SA --> REP
    PA -.-> UA
    PA -.-> SIG
    PA -.-> JA4

    REP --> GEO
    REP --> CIDR
    PA --> RATEZ
    SA --> RATEZ
    CT --> RATEZ
    PA -. bump .-> STATZ
    SA -. bump .-> STATZ
    CT -. read .-> STATZ
```

- **Solid arrows** are the per-request control path; **dotted arrows** are the
  request-aware data layers and the shm-counter side effects.
- The **shared core** (`reputation_check`) is stateless across workers: every
  list/pattern resolves at config time, the geo DB is `mmap`'d read-only
  (fork copy-on-write), and the only writable shared state is the two shm zones
  (rate + stats), both lock-free.
- The **HTTP-only layers** never run at L4 (no headers / request line) and the
  mail head is pure IP reputation (+ rate limit) — see the per-head sections
  below.


## Repository layout

```
.
├── CMakeLists.txt               super-build: fetch + build OpenSSL/zlib-ng/nginx
├── cmake/Versions.cmake         pinned PKG_* versions, URLs, SHA256 hashes
├── modules/ngx_http_heavybag/        the dynamic module
│   ├── config                   nginx addon build descriptor (one .so, 2 modules)
│   ├── lists/                   path/field & UA signature lists (hot-reloadable)
│   │   ├── scanners.list           scanner path patterns   -> 404/403/444
│   │   ├── args.list               query-string signatures -> $waf_reason=args
│   │   ├── cookie.list             Cookie-header signatures -> $waf_reason=cookie
│   │   ├── referer.list            Referer-header sigs     -> $waf_reason=referer
│   │   ├── scanner-ua.list         security tools  -> $waf_type=scanner
│   │   ├── ai-crawler.list         LLM/AI crawlers -> $waf_type=ai-crawler
│   │   ├── crawler.list            search engines  -> $waf_type=crawler
│   │   ├── bot.list                social/monitor/HTTP libs -> $waf_type=bot
│   │   ├── ja4.list                JA4 -> coarse TLS family (spoof signal)
│   │   └── verified-crawler.list   crawler CIDR test fixture (fake-bot / verified-bot geo bypass)
│   ├── tools/                   offline generators / fixture tooling, e.g.
│   │   ├── regen-ja4-list.py       ja4db CSV -> ja4.list
│   │   └── regen-verified-crawler.py  published crawler JSON -> waf_verified_bot CIDR list
│   └── src/
│       ├── ngx_http_heavybag_module.c  HTTP module glue: directives, phases, merge, $waf_* vars
│       ├── ngx_http_heavybag.h         shared HTTP types / loc_conf
│       ├── ngx_http_heavybag_ua_enums.h  UA enum -> string tables
│       ├── heavybag_match.{c,h}         scanner/args/cookie/referer regex buckets + UA classification
│       ├── heavybag_ua_parse.{c,h}      descriptive UA parser ($waf_ua_* variables)
│       ├── heavybag_spoof.{c,h}         Apache Server header + error-page spoof
│       ├── heavybag_geo.{c,h}           IPFire location.db reader (embedded nanolibloc) + ECDSA verify
│       ├── heavybag_ja4.{c,h}           JA4 TLS fingerprint + spoof signal
│       ├── heavybag_rep.h               shared rep_conf + reputation prototypes
│       ├── heavybag_reputation.{c,h}    shared reputation core + config helpers
│       ├── heavybag_rate.{c,h}          lock-free per-IP token-bucket rate limiter
│       ├── heavybag_status.{c,h}        lock-free statistics endpoint (plain/json/prometheus)
│       ├── heavybag_authhttp.{c,h}      ngx_mail auth_http content handler
│       └── heavybag_stream.c            ngx_stream_heavybag_module (L4 reputation head)
├── geodb/
│   ├── location.db              IPFire location database (uncompressed)
├── reference/                   nanolibloc.c (basis), loctest.c (geo oracle), locverify.c (signature oracle), geolookup.c (combined geo+sig oracle)
├── sandbox/                     runnable test env AND the build install prefix
│   ├── nginx.conf               full HTTP + mail example config   (tracked)
│   ├── certs/                   self-signed test cert/key          (tracked)
│   ├── html/                    test documents                     (tracked)
│   ├── sbin/nginx               installed by the build             (generated)
│   ├── modules/*.so             installed by the build             (generated)
│   └── conf/ logs/ *_temp/      nginx runtime dirs                 (generated)
```


## Building

The toolchain is a **CMake super-build**. From a clean checkout it downloads
version-pinned sources (OpenSSL, zlib-ng, nginx), builds them, and installs
the nginx binary + heavybag module into the runnable `sandbox/` tree — no vendored
trees, no manual `./configure` dance.

### Prerequisites

- CMake ≥ 3.16, a C toolchain (gcc/clang), `make`, and network access
  (sources are fetched at build time).
- PCRE2 dev headers (linked dynamically) and the usual nginx build deps.
  **PCRE2 is a hard requirement, not a preference.** The module bounds every
  regex match with an explicit match/depth limit through the PCRE2 API; nginx's
  legacy PCRE1 wrapper exposes no such knob, so that path would apply
  operator-supplied patterns to hostile input with unbounded backtracking
  (ReDoS). Building against an `--with-pcre` (PCRE1) nginx therefore fails
  loudly at compile time rather than shipping an unbounded matcher.
- Everything else is fetched and built by CMake:
  - **OpenSSL 3.5.9** — built from source and statically linked, because
    native QUIC needs OpenSSL ≥ 3.5 (the host's 3.0.2 is too old). nginx
    builds it in-tree via `--with-openssl=<src>`.
  - **zlib-ng 2.3.3** — built statically (`--zlib-compat --static`) and
    linked in place of the system dynamic zlib.
  - **nginx 1.31.9** — configured with the full flag set and the heavybag module
    as a dynamic add-on. 1.31.9 (18 Nov 2026) fixes ten CVEs, several in
    modules this build enables: HTTP/2 and HTTP/3 use-after-frees and an
    HTTP/2 flow-control overflow, a mail proxy use-after-free, stream client
    certificates verified against the default server instead of the
    SNI-selected one, an `ssl_preread` ClientHello misparse, and an endless
    loop reading a request body over SSL. 1.31.6 and 1.31.7 had fixed six
    advisories that affect the earlier pin 1.31.3, among them an HTTP/3
    request-body injection (CVE-2026-95101). Both lists are in
    `docs/threat-intel-sources.md` §8. The
    module `.so` is ABI-bound to the nginx version it was built against, so
    rebuild it after every nginx bump (`docs/runbooks/build-matrix.md`).
    The earlier 1.31.3 release had already fixed three memory-corruption CVEs
    relevant to an edge proxy: a heap overflow in the `map` directive's regex
    handling (CVE-2026-42533, directly relevant to the WAF's regex maps), a
    use-after-free in `ngx_http_ssi_filter_module` on crafted proxied
    responses (CVE-2026-56434), and an uninitialized-memory disclosure via
    unnamed regex captures (CVE-2026-60005).

Versions and URLs are pinned in [`cmake/Versions.cmake`](cmake/Versions.cmake);
bump a `PKG_*_VERSION` there (or pass `-DPKG_*_VERSION=…`) to change a
dependency — that is the whole edit. The matching SHA256 is resolved
automatically (the tarball is fetched once into `build/dl-cache/`, hashed, and
reused), so no hash is pasted by hand; pass `-D<DEP>_SHA256=<hex>` to pin one
explicitly for an audited build. PCRE2 is pinned at 10.49 (built in-tree with
JIT).

### One-shot build

```sh
cmake -B build -S .
cmake --build build -j
```

This installs, into the `sandbox/` tree (the nginx prefix), at stable
repo-relative paths:

- `sandbox/sbin/nginx` — the binary (OpenSSL 3.5.9 + static zlib-ng)
- `sandbox/modules/ngx_http_heavybag_module.so` — the heavybag dynamic module

(`sandbox/` doubles as the build install prefix and the runnable test env;
the generated `sbin/`, `modules/`, `conf/`, `logs/`, `*_temp/` are gitignored,
while `nginx.conf`, `certs/`, and `html/` are tracked.)

> **Note — clean-build stamp race.** On a *fresh* checkout the very long
> in-tree OpenSSL compile can make the first `cmake --build` step report a
> spurious non-zero exit before CMake writes its stamp. If that happens, just
> run `cmake --build build -j` **again** — the second pass finds the build
> done and proceeds to `make install`. Incremental builds are unaffected.

### Fast module iteration

Day-to-day module edits should not re-run the whole chain. After the first
full build, rebuild just the `.so` and refresh `sandbox/modules/` with:

```sh
cmake --build build --target heavybag_module
```

It runs `make modules` in the already-built nginx tree and copies the fresh
`ngx_http_heavybag_module.so` into `sandbox/modules/`.

### Verifying the build

```sh
sandbox/sbin/nginx -V                 # OpenSSL 3.5.9, --with-http_v3_module, --with-mail
ldd sandbox/sbin/nginx                # no libz.so -> zlib-ng is static
strings sandbox/sbin/nginx | grep -i zlib-ng
```

### ⚠️ Gotchas (read before you build)

1. **The OpenSSL-rebuild trap (handled).** Re-running nginx's `./configure`
   bumps `objs/Makefile`'s mtime, and the next `make` then tries a *full*
   OpenSSL rebuild. The super-build guards against this: before each nginx
   `make` it touches `<openssl-src>/.openssl/include/openssl/ssl.h` if
   present (a no-op on the first build). You do not need to do this by hand.

2. **A new module source file requires a re-configure.** Adding a `.c` to
   `modules/ngx_http_heavybag/config` is not picked up by the `heavybag_module` fast
   target alone — the nginx tree must be re-configured. Drop the configure
   stamp so the nginx ExternalProject re-runs `./configure` + `make` on the
   next build (without re-downloading the sources):

   ```sh
   rm -f build/nginx_ext-prefix/src/nginx_ext-stamp/nginx_ext-configure
   cmake --build build -j
   ```

   (Or wipe `build/` entirely for a clean, re-downloading run.)

3. **A dynamic `.so` is NOT hot-reloaded.** `nginx -s reload` does not load
   new module *code*. After rebuilding the `.so`, do a full **stop + start**
   of the running nginx. (Config and the scanner list / geo DB *are*
   reloadable — see below; only the compiled module code is not.)


## Configuration

### Loading the module

```nginx
load_module /path/to/sandbox/modules/ngx_http_heavybag_module.so;
```

### Directive reference

The directives below are the **HTTP** set: valid in `http`, `server`, and
`location` contexts, inheriting downward (merge), **except** `waf_mail_auth`,
which is `location`-only. `waf_blocklist`/`waf_allowlist`/`waf_trusted_proxy`
take a single CIDR each but may be repeated to build up a list. The reputation
and geo directives are mirrored in the **stream** context for the L4 head —
see [Stream (L4) protection](#stream-l4-protection). UA classification always
runs and is exposed as the [`$waf_type`](#user-agent-classification-waf_type)
variable, independent of `waf` / `waf_bot_block`.

| Directive | Args | Default | Purpose |
|---|---|---|---|
| `waf` | `off`\|`detect`\|`enforce` (alias `on`) | `enforce` | Mode for the HTTP `POST_READ` + `PREACCESS` handlers (reputation, UA block, scanner, method, ASN). `off` skips them; `enforce` (and the back-compat alias `on`) blocks; **`detect`** runs every check but **never blocks** — it lets the request through (`NGX_DECLINED`) and bumps the `would_block[reason]` counters instead, so you can size a policy before enforcing it. **Fail-closed (CWE-636):** an *unset* `waf` now defaults to **`enforce`** (it used to be `off`), and any value other than `off`/`detect` takes the blocking path. Does **not** gate spoofing or `$waf_type` classification. |
| `waf_bot_block` | `on`\|`off` | `off` | Block only **hostile** User-Agents: `scanner` tools and empty/missing UA (→ 404). `crawler`/`ai-crawler`/`bot` are classified into `$waf_type` but **never** blocked by this flag. |
| `waf_scanner_list` | `<path>` | — | Load scanner **path** patterns from a file (compiled into action buckets). |
| `waf_args_list` | `<path>` | — | Signature patterns matched against the **query string** (`r->args`, %-decoded). Same action-bucketed file format as `waf_scanner_list` (`404`/`403`/`444`) → `$waf_reason=args`. Hot-reloadable. |
| `waf_cookie_list` | `<path>` | — | Signature patterns matched against **every `Cookie`** request header → `$waf_reason=cookie`. Same file format; hot-reloadable. |
| `waf_referer_list` | `<path>` | — | Signature patterns matched against the **`Referer`** header (%-decoded) → `$waf_reason=referer`. Same file format; hot-reloadable. Evaluated after the scanner path, in order args → cookie → referer (first hit wins). |
| `waf_scanner_ua_list` | `<path>` | — | UA signatures for security tools → `$waf_type=scanner`. |
| `waf_ai_crawler_list` | `<path>` | — | UA signatures for LLM/AI crawlers → `$waf_type=ai-crawler`. |
| `waf_crawler_list` | `<path>` | — | UA signatures for search-engine/archival crawlers → `$waf_type=crawler`. |
| `waf_bot_list` | `<path>` | — | UA signatures for social/monitor/feed/HTTP-library clients → `$waf_type=bot`. |
| `waf_fake_bot_block` | `on`\|`off` | `off` | Verify a self-declared crawler really originates from its operator's published IP ranges. When `on`, a request whose `$waf_type` is `crawler`/`ai-crawler` **and** whose class has a `waf_verified_bot` CIDR list configured is blocked **403** when the canonical client IP is **not** inside that list (a fake bot). A class with no list is silently skipped. Independent of `waf_bot_block`; detect-mode-aware (records `would_block[fake_bot]`). See [Verified-bot verification](#verified-bot-fake-bot-verification). |
| `waf_verified_bot` | `<class> <path>` | — | Load the published CIDR allowlist for one verifiable class. `<class>` is `crawler` or `ai_crawler` (any other token is a config error); `<path>` is a plain CIDR-per-line file (generate it with [`tools/regen-verified-crawler.py`](#generating-the-verified-crawler-list)). Per class; **hot-reloadable**. Used only by `waf_fake_bot_block on` and `waf_geo_whitelist_verified_bot on`. |
| `waf_geo_whitelist_verified_bot` | `on`\|`off` | `off` | **HTTP only.** Let a *verified* search/AI crawler through a `waf_geo_whitelist` miss: when the reputation verdict is `geo_whitelist` (404), the request is classified `crawler`/`ai-crawler` **and** its canonical client IP is inside that class's `waf_verified_bot` list, the geo-whitelist verdict is lifted (`$waf_reason=verified_bot`, counter `http_verified_bot_geo_bypass`). Lifts **only** that verdict: allowlist/blocklist/flags/ASN/`flag_cc` are decided earlier and still deny, and every later stage (method, rate, spoof, `waf_bot_block`, fake-bot, scanner, args/cookie/referer) still runs and can block. See [Verified crawlers and the geo whitelist](#verified-crawlers-and-the-geo-whitelist). |
| `waf_verified_bot_rdns` | `<class> <suffix> …` | — | **HTTP only.** Forward-confirmed reverse DNS fallback for `waf_geo_whitelist_verified_bot`, for crawlers that publish no IP list (or when the CIDR check fails): PTR(client IP) must end in one of the suffixes on a label boundary and that hostname's A/AAAA must contain the client IP. `<class>` is `crawler` or `ai_crawler`; a suffix may be written `googlebot.com`, `.googlebot.com` or `googlebot.com.` (all mean the domain and every name below it; case-insensitive; a single label such as `com` is refused, and so is any suffix equal to or below a shared-tenant cloud / hosting zone such as `googleusercontent.com` or `amazonaws.com`). Asynchronous on the core `resolver`, the whole check bounded by one `resolver_timeout`; failure / timeout keeps the 404. A level that sets a class replaces the parent's list for that class; the same class twice at one level is an error. Requires `waf_rdns_cache` and a `resolver` for every server/location it applies to (both checked at config load). See [Forward-confirmed reverse DNS](#forward-confirmed-reverse-dns-waf_verified_bot_rdns). |
| `waf_rdns_cache` | `zone=<size> [valid=<time>] [invalid=<time>]` | `valid=1h invalid=10m` | **`http` (main) only.** The shared FCrDNS result cache (shm zone `waf_rdns`, min 8 pages; when full, expired then unconfirmed entries are evicted first), keyed by client IP. `valid` = TTL of a confirmed result, `invalid` = TTL of a negative one; DNS errors and timeouts are always cached for a fixed 60 s. `0` disables caching that outcome. Required by `waf_verified_bot_rdns`. |
| `waf_ja4_list` | `<path>` | — | Load the JA4-fingerprint → coarse-TLS-family table (`<ja4> <family>` per line; family ∈ `chromium`/`firefox`/`safari`/`tool`/`bot`/`unknown`) consumed by [`$waf_ua_is_spoofed`](#descriptive-ua-variables-waf_ua_). **Optional** — when unset the JA4 half of the spoof signal is inert and `$waf_ua_is_spoofed` degrades to the CIDR-only half. Regenerate offline from a ja4db dump (procedure in the shipped `lists/ja4.list` header). Hot-reloadable. |
| `waf_server_token` | `<string>` | `Apache/2.4.68 (Unix)` | The fake `Server:` token and the error-page fingerprint. |
| `waf_reason_header` | `on`\|`off` | `off` | Stamp the per-request heavybag verdict token (`$waf_reason`: `none`, `scanner_path`, `args`, `fake_bot`, …) onto the response as `X-WAF-Reason`. **OFF by default — production must not disclose which rule matched** (it aids evasion). Intended for the detect-mode replay/test harness, where it gives per-request verdict attribution on the wire. Independent of `waf` mode (renders `none` when no verdict was resolved). |
| `waf_geo_db` | `<path>` | — | Path to the IPFire `location.db` (mmap'd read-only; read by the embedded nanolibloc adaptation, no libloc dependency). **Update it atomically:** write the new file under a temporary name and `rename(2)` it over the live path (`mv` on the same filesystem). **Never truncate or rewrite it in place** (`> location.db`, `curl -o`/`wget -O` onto the live path, `cp` over it, `rsync --inplace`): the file stays mmap'd for the whole configuration cycle, and shortening the inode under a live mapping makes every worker that reads past the new EOF take **SIGBUS** mid-request. `rename(2)` only swaps the directory entry, so the old inode stays alive for the running workers until the next reload re-maps. heavybag rejects a size change it detects *during* load, but a truncation *after* a successful load stays fatal by design (the same trade-off nginx makes for its own mmap'd files). |
| `waf_geo_block` | `<CC> …` | — | Block these country codes (ISO-3166 two-letter, plus IPFire specials A1/A2/A3/T1/XD) → 403. |
| `waf_asn_block` | `<ASN> …` | — | Block these autonomous systems (decimal, 1..4294967295) when the client IP resolves to one via the geo DB → 403. `asn==0` / no record fails open. Repeatable / multi-arg. |
| `waf_method_allow` | `<METHOD> …` | — | **Whitelist:** only the listed HTTP methods pass; every other method → 404. Standard methods (GET, HEAD, POST, PUT, DELETE, OPTIONS, PATCH, TRACE, the WebDAV verbs, …) map to nginx's method bits; non-standard names (e.g. TRACK) are matched verbatim. Wins over `waf_method_deny`. |
| `waf_method_deny` | `<METHOD> …` | — | **Blacklist:** the listed methods → 404; everything else passes. (Note: nginx core may reject `TRACE` before the WAF, depending on its `allow_special_method` / `limit_except` configuration.) |
| `waf_geo_whitelist` | `<CC> …` | — | **Allow only** these countries; every other country and any IP with no geo record → 404. Wins over `waf_geo_block`. Repeatable / multi-arg. |
| `waf_flag_block` | `<flag> …` | — | Block by libloc network flag: `anonymous-proxy` (alias `anon`), `satellite`, `anycast`, `tor`, `drop`, plus the `unknown` pseudo-flag below. **One policy unit:** a level that spells out its own `waf_flag_block` overrides the parent's entirely (it inherits none of it); a level that does not use the directive inherits all of it. |
| `waf_flag_block … unknown` | *(token)* | off | Also deny a source the geo database has **no record** for. **Off by default:** an unresolvable source passes the reputation stage, which is the deny-list convention — AWS WAF labels such an IP `XX`, which matches no country list; Cloudflare exposes `XX` so you can name it explicitly (`ip.src.country in {"T1" "XX"}`); nginx's own geoip2 leaves it to your `map` default. Absence from the database is a data-freshness gap, not proof of Tor-ness, and it is not attacker-controllable (nobody can remove themselves from the DB). Turn it on only when your traffic is expected to be fully resolvable — **it also denies loopback, RFC1918 and anything else absent from the DB**, so pair it with `waf_allowlist` for your own infrastructure. Whitelist mode (`waf_geo_whitelist`) is fail-closed on its own and ignores this token. |
| `waf_trusted_proxy` | `<cidr>` | — | Trust `X-Forwarded-For` only from these peers when deriving the canonical client IP. |
| `waf_blocklist` | `<cidr>` | — | Statically deny this network (→ 403). Repeatable. |
| `waf_allowlist` | `<cidr>` | — | Allow this network. Repeatable. With the default `waf_allowlist_scope full` an allowlisted client skips the **whole** pipeline — reputation **and** every later stage (method, rate limit, UA block, fake-bot, spoof, scanner, args/cookie/referer); with `waf_allowlist_scope reputation` it skips only the reputation checks. |
| `waf_allowlist_scope` | `full`\|`reputation` | `full` | How far a `waf_allowlist` hit short-circuits. `full`: "trusted == trusted", every later stage is skipped and the request is counted as allowed (`http_allowlist_hits`). `reputation`: only the reputation stage is exempted; method / rate / UA / fake-bot / spoof / scanner / signature checks still run (the paranoid posture). Also honoured by the `waf_mail_auth` endpoint (rate stage). HTTP contexts only: the stream head has no such directive and always behaves as `full`. |
| `waf_rate_zone` | `size=<size>` | — | **`http` (main) only.** Declare the single process-wide per-IP rate-limit shared-memory zone (min 8 pages). One zone, keyed by client IP only, shared by every `waf_rate_limit`/`waf_stream_rate_limit` rule and by the stream + mail heads. Must be declared **before** any `waf_rate_limit`. See [Rate limiting](#rate-limiting-token-bucket). |
| `waf_rate_limit` | `rate=Nr/s\|Nr/m\|Nr/h [burst=N] [for_geo=CC,…]` | — | Per-IP token-bucket limit; over the limit → **429**. `rate` is the steady refill, `burst` the bucket capacity (default = one period's worth). Repeatable: at most **one default** rule (no `for_geo`) plus any number of country-scoped `for_geo` overrides. Detect-mode-aware (`would_block[rate_limit]`). Requires `waf_rate_zone`. |
| `waf_mail_auth` | *(none)* | — | Turn this `location` into the `ngx_mail` `auth_http` endpoint. |
| `waf_mail_backend` | `<ip> <port>` | — | Upstream MTA returned as `Auth-Server`/`Auth-Port` on allow. **Numeric IP only** (the mail proxy cannot resolve hostnames). |
| `waf_mail_trusted_secret` | `<token>` | — | Shared secret that authenticates the caller of the `auth_http` endpoint. The forwarded `Client-IP` is honoured **only** when the request comes from a loopback/unix peer **and** carries an `X-WAF-Key` header matching this token (constant-time compare). Everything else — no secret configured, header missing or mismatched, remote peer — is **fail-closed**: `Client-IP` is ignored and the real connection peer is judged. Set the same token on the mail side with `auth_http_header X-WAF-Key "<token>";`. See [Mail (SMTP) protection](#mail-smtp-protection). |
| `waf_mail_failopen` | `on`\|`off` | `on` | What to do when an **authenticated** caller sends an auth request whose `Client-IP` is missing or unparseable. Default `on` = **fail open: that request is allowed with no WAF judgement at all** (no reputation check, no rate limit), so a malformed header cannot break mail delivery; it is WARN-logged and, having reached no verdict, is not counted in `/waf/status`. `off` denies it instead (`Auth-Status: mail client-ip missing`). |
| `waf_status` | *(none)* | — | `location`-only. Turn this `location` into the lock-free statistics endpoint (see [Statistics / status endpoint](#statistics--status-endpoint)). Wrap it in an access-restricted location. |

### Scanner list file format

One PCRE2 pattern per line, with an optional trailing action token:

```
<pattern>[ <action>]        # action ∈ { 404 (default), 403, 444 }
```

- Lines are trimmed; blank lines and `#` comments are ignored.
- **Anchor every pattern with `^`.** Patterns match the normalized request
  URI (`r->uri`) case-insensitively; an unanchored pattern can match
  mid-URI and block legitimate paths.
- Patterns sharing an action are concatenated into **one** anchored
  alternation regex and JIT-compiled once, so matching is a single regex
  exec per action bucket at request time — not one exec per pattern.
- Actions map to: `404` → `NGX_HTTP_NOT_FOUND`, `403` → `NGX_HTTP_FORBIDDEN`,
  `444` → `NGX_HTTP_CLOSE` (drop the connection).
- The file is **hot-reloadable**: `nginx -s reload` re-reads and recompiles
  it; the old regex is freed with the old config pool.
- The **same file format** (including the `404`/`403`/`444` action tokens)
  applies to the request-field signature lists `waf_args_list` /
  `waf_cookie_list` / `waf_referer_list` — they match the query string / the
  `Cookie` header(s) / the `Referer` header (each %-decoded) instead of the URI.

Example:

```
^/wp-
^/xmlrpc\.php$
^/\.git
^/phpmyadmin/ 403
^/owa 444
```

### User-Agent classification (`$waf_type`)

Every request's `User-Agent` is classified into exactly one bucket, exposed
as the **`$waf_type`** nginx variable. Classification is **decoupled from
blocking**: it always runs (even under `waf off`), and the operator decides
what to do with each class.

| `$waf_type` | Source | Blocked by `waf_bot_block`? |
|---|---|---|
| `scanner` | `waf_scanner_ua_list` (sqlmap, nikto, nmap, nuclei, …) | **yes** → 404 |
| `ai-crawler` | `waf_ai_crawler_list` (GPTBot, ClaudeBot, CCBot, Bytespider, …) | no (flag-only) |
| `crawler` | `waf_crawler_list` (Googlebot, bingbot, Baiduspider, …) | no (flag-only) |
| `bot` | `waf_bot_list` (facebookexternalhit, curl, python-requests, …) | no (flag-only) |
| `regular` | no signature matched (assume human) | no |
| `empty` | missing / empty `User-Agent` | **yes** → 404 |

Lists are matched in **priority order** scanner → ai-crawler → crawler → bot;
the first hit wins (so `Applebot-Extended` resolves to `ai-crawler`, not the
`Applebot` token in `crawler.list`). `spider` is **not** a separate class —
industry practice treats spider ≡ crawler, so spider tokens live in
`crawler.list`.

**UA list file format** — one case-insensitive PCRE2 fragment per line; blank
lines and lines starting with `#` are ignored; the whole trimmed line is the
pattern. Note there is **no** action token and **no inline comments** (`#`
only starts a comment at the beginning of a line). Each list compiles to one
alternation regex (a single exec per category) and is **hot-reloadable**.

```
# bot.list (excerpt) -- full-line comments only, one fragment per line
facebookexternalhit
python-requests
curl/
^Java/
Apache-HttpClient
```

In the excerpt above, `curl/` matches `curl/8.5.0` (the `/` is a literal), and
`^Java/` anchors at the start of the UA so it matches `Java/1.8` but not a
browser that merely mentions "java" elsewhere.

> **Watch-outs.** Tokens are regex fragments: `.` and `/` are significant
> (escape `\.` for a literal dot when you need precision — over-matching is
> usually harmless). **Never** seed a bare `bot`, `spider`, `crawl`, or
> `Mozilla` token — they false-positive on legitimate clients and on each
> other. Use the distinctive product/library name.

The `$waf_type` variable is `NOCACHEABLE` and works in `if`, `add_header`,
`log_format`, `map`, etc. — use it to tag, route, or rate-limit by class
without blocking:

```nginx
# surface the classification to upstreams / logs
add_header X-WAF-Type $waf_type always;
proxy_set_header X-Client-Class $waf_type;

# e.g. send AI crawlers to a thin/204 location instead of blocking them
if ($waf_type = ai-crawler) { return 204; }
```

Seed lists ship in [`modules/ngx_http_heavybag/lists/`](modules/ngx_http_heavybag/lists/),
distilled from Matomo `bots.yml`, monperrus/crawler-user-agents,
ai.robots.txt, and CrawlerDetect. They drift (AI crawlers especially) — a
config reload recompiles them, so updates are a reload, not a rebuild.

### Verified-bot (fake-bot) verification

UA classification alone trusts the client's word: anyone can send
`User-Agent: Googlebot`. Real crawlers publish the IP ranges they originate
from; impersonators do not. With `waf_fake_bot_block on` and a `waf_verified_bot`
list for the class, the `PREACCESS` phase blocks (**403**) a request that *claims*
to be a `crawler`/`ai-crawler` but whose canonical client IP is **outside** the
published range.

The check is **fully stateless**: no reverse/forward DNS, no per-IP cache, no
request-path I/O. The published ranges are downloaded **offline** (a cron job
converts e.g. Google's `common-crawlers.json` (renamed upstream from `googlebot.json` on 2026-03-31: `https://developers.google.com/static/crawling/ipranges/common-crawlers.json`) into a plain CIDR list — see [Generating the verified-crawler list](#generating-the-verified-crawler-list)) and loaded once
at config time, then matched with nginx's built-in `ngx_cidr_match`. It runs
*after* the `waf_bot_block` UA gate and *before* the scanner-path scan.

```nginx
waf_fake_bot_block on;
waf_verified_bot   crawler    /etc/nginx/lists/verified-googlebot.list;
waf_verified_bot   ai_crawler /etc/nginx/lists/verified-ai.list;
```

**Verified-bot CIDR file format** — one `addr/prefix` per line; blank lines and
lines starting with `#` are ignored. Producing the file (JSON → CIDR) is the
offline cron's job, never heavybag's.

```
# verified-googlebot.list (excerpt)
66.249.64.0/19
2001:4860:4801::/48
```

- **Class token** is `crawler` or `ai_crawler` (underscore — the config token,
  distinct from the hyphenated `$waf_type` value `ai-crawler`). Any other token
  is a hard config error.
- **Empty / comments-only file** → the class is left **unconfigured and silently
  skipped** (it is never a zero-element "block everything" allowlist). A
  **malformed CIDR line** aborts the reload (the old config stays live) — it
  never degrades to a permissive state.
- **Staged rollout:** run a newly-added class under `waf detect` first — it
  records `would_block[fake_bot]` without blocking, so you can prove the list is
  complete before enforcing.
- **`waf_allowlist` and fake bots depend on `waf_allowlist_scope`.** With the
  default `full` scope an allowlisted IP skips **every** later stage, the
  fake-bot check included — an allowlisted IP sending `User-Agent: Googlebot`
  from outside the verified range is **allowed**. Only with
  `waf_allowlist_scope reputation` does the allowlist exempt the reputation
  stage alone, so that request is still 403'd (allowlist governs *who*, this
  check governs *UA honesty*). Pick `reputation` if you want the two orthogonal.
- **XFF is load-bearing here.** Because this now gates an **allow** decision on
  the client IP, the canonical IP must be trustworthy: it is XFF-derived only
  when the connection peer is in [`waf_trusted_proxy`](#configuration) (recursive
  walk). List **only** genuinely controlled CDN/LB ranges there, and have the
  front proxy *overwrite* (not append) the client `X-Forwarded-For` — otherwise a
  spoofed leftmost address could be honoured. A direct attacker who is *not*
  behind a trusted proxy cannot influence the IP and is correctly blocked.
- **Cost.** `ngx_cidr_match` is O(n) per request. Googlebot/Bingbot ranges are
  tiny (negligible). `ai_crawler` published lists can be large, and
  `User-Agent: GPTBot` spam forces the full scan — an accepted, opt-in trade-off;
  revisit only if a list grows past a few hundred CIDRs.

#### Verified crawlers and the geo whitelist

`waf_geo_whitelist` hides the site (404) from every country not on the list —
including the search engines you want to be indexed by, whose crawlers mostly
originate from US ranges. `waf_geo_whitelist_verified_bot on` (**HTTP only**,
default `off`) lets a **verified** crawler through:

```nginx
waf_geo_whitelist               HU AT DE;
waf_crawler_list                /etc/nginx/lists/crawler.list;
waf_verified_bot                crawler /etc/nginx/lists/verified-crawler.list;
waf_geo_whitelist_verified_bot  on;
```

- **What is lifted.** Only the `geo_whitelist` verdict (country not on the list,
  or no geo record). Allowlist, blocklist, network flags, `waf_asn_block` and the
  special-source codes (`flag_cc`: A1/A2/A3/T1/XD) are decided **before** the
  whitelist step and still deny. A no-record miss is *not* lifted when
  `waf_flag_block unknown` is set (you asked to deny unresolvable sources).
- **Who qualifies.** The request must classify as `crawler` / `ai-crawler`
  (`$waf_type`) **and** its canonical client IP must be inside **that class's**
  `waf_verified_bot` list. A browser UA from a Google range, or a Googlebot UA
  from anywhere else, still gets the 404. The UA is classified once per request
  (the same result feeds `$waf_type` and the later stages).
- **Class-level, not vendor-level.** The CIDR match is per class: if Google and
  Bing ranges share one `crawler` list, a `Googlebot` UA from a Bing range
  passes. Use separate classes (e.g. AI crawlers under `ai_crawler`) if that
  distinction matters.
- **Later stages still apply.** The lifted request continues through method,
  rate limit, spoof, `waf_bot_block`, fake-bot, scanner path and the
  args/cookie/referer signatures; any of them can still block it, and the
  block's reason replaces `verified_bot`.
- **Observability.** An allowed request renders `$waf_reason=verified_bot`; every
  lifted geo verdict bumps `http_verified_bot_geo_bypass` (plain) /
  `http.verified_bot_geo_bypass` (json) /
  `heavybag_http_verified_bot_geo_bypass_total` (prometheus). The counter is
  bumped where the verdict is lifted, so it also counts a lifted request that a
  later stage then blocks. In `detect` mode a lifted request records no
  `would_block[geo_whitelist]`.
- **Trust.** Same XFF rule as fake-bot verification: the canonical IP is only as
  trustworthy as your `waf_trusted_proxy` list.
- **Scope.** The HTTP request path only — the stream head and the
  `waf_mail_auth` endpoint never apply it.

##### Forward-confirmed reverse DNS (`waf_verified_bot_rdns`)

Some crawlers publish no IP list; their operators document **forward-confirmed
reverse DNS** (FCrDNS) as the verification method instead. Google and Bing do
both. `waf_verified_bot_rdns` adds it as a fallback to the lift above:

```nginx
http {
    resolver          127.0.0.53 valid=300s;   # your local caching resolver
    resolver_timeout  2s;                      # = worst-case suspend per request
    waf_rdns_cache    zone=10m valid=1h invalid=10m;

    server {
        waf_geo_whitelist               HU AT DE;
        waf_crawler_list                /etc/nginx/lists/crawler.list;
        waf_verified_bot                crawler /etc/nginx/lists/verified-crawler.list;
        # Google: googlebot.com (Googlebot), google.com (special-case crawlers);
        # Bing: search.msn.com
        waf_verified_bot_rdns           crawler googlebot.com google.com search.msn.com;
        waf_geo_whitelist_verified_bot  on;
    }
}
```

> **Only use zones the crawler operator alone controls.** A suffix is a
> security boundary: anybody who can get a forward-confirming PTR record under
> it is "verified". Shared hosting / cloud zones hand that to every tenant —
> e.g. *every* Google Compute Engine VM has a PTR under
> `bc.googleusercontent.com` that forward-confirms, so listing
> `googleusercontent.com` would let any GCE customer bypass the geo whitelist
> with a Googlebot UA. Never use suffixes of shared-tenant zones such as
> `googleusercontent.com`, `amazonaws.com`, `cloudfront.net`,
> `cloudapp.azure.com` / `cloudapp.net` / `azurewebsites.net`, `appspot.com`,
> `herokuapp.com`, `linodeusercontent.com`, `digitaloceanspaces.com`,
> `vultrusercontent.com`; the module refuses those (and any name below them) at
> config load. Use the operators' documented crawler zones: `googlebot.com` and
> `google.com` for Google (per Google's crawler-verification documentation),
> `search.msn.com` for Bing.

- **When it runs.** Exactly the same gate as the CIDR lift (`waf_geo_whitelist_verified_bot on`,
  verdict `geo_whitelist`, the `waf_flag_block unknown` exclusion, UA classified
  `crawler` / `ai-crawler`), and only when the CIDR check did not already lift it
  (no list for the class, or the IP is outside it) **and** the class has
  suffixes. A browser UA never triggers a DNS query.
- **The check.** (1) PTR of the canonical client IP → hostname (lower-cased,
  trailing dot dropped; a name with bytes outside `[a-z0-9._-]` is rejected).
  (2) The hostname must end in one of the class's suffixes **on a label
  boundary**: `googlebot.com` matches `googlebot.com` and `crawl-1.googlebot.com`,
  never `evilgooglebot.com` or `googlebot.com.example`. Otherwise no forward query
  is sent. (3) A/AAAA of that hostname must contain **exactly** the client IP.
  Success lifts the verdict exactly like the CIDR path (`$waf_reason=verified_bot`,
  `http_verified_bot_geo_bypass`, every later stage still runs). A PTR that matches
  a suffix but does not map back to the client (the classic spoofed-PTR attempt)
  is logged once at `info`: `rdns forward-confirm failed: <ip> has PTR "<name>" …`.
- **Never fails open.** NXDOMAIN, a non-matching name, a forward mismatch, SERVFAIL,
  a timeout or no resolver answer all leave the `geo_whitelist` 404 standing.
- **Asynchronous.** The worker never blocks: on a cache miss the request is
  suspended in PREACCESS while nginx's own resolver runs the PTR and then the
  forward lookup, and resumed afterwards (the resumed pass is not counted
  twice). If the client disconnects mid-lookup the pending resolver query is
  cancelled with the request; if the request is internally redirected while
  the lookup runs (e.g. `post_action` after a client abort), the late answer is
  dropped without touching the redirected request. The PTR and the forward
  lookup share **one** deadline: the forward step only gets what the PTR step
  left of `resolver_timeout` (none left → not verified), so the worst-case
  suspend of the **first** request from a new address is `resolver_timeout`.
  Keep it short in locations using rDNS — 2–5 s is plenty for a local caching
  resolver. At most 256 lookups per worker run concurrently; beyond that a
  request is simply not verified (counted as failed).
- **Resolver.** Uses the core `resolver` / `resolver_timeout` of the location.
  A location where `waf_verified_bot_rdns` applies but no `resolver` is
  configured is a config error (nginx's implicit dummy resolver could never
  answer). Point it at a local caching resolver. IPv6 clients need the resolver's
  AAAA lookups (`ipv6=on`, the default).
- **Cache.** `waf_rdns_cache` (http{} only, required) is shared by all workers and
  keyed by client IP; it stores the PTR hostname with the outcome, so the suffix
  check is re-applied per location / class when an entry is read. A confirmed
  result lives `valid` (default 1h), a negative one `invalid` (default 10m),
  errors and timeouts a fixed 60s. When the zone is full, expired entries are
  evicted first, then unconfirmed / negative / error entries from the least
  recently used end (bounded scan); a confirmed entry is only ever displaced by
  another confirmed one — so an attacker rotating through many addresses (e.g.
  an IPv6 /64) cannot flush genuine crawlers' verdicts out of the cache.
  Internal redirects reuse it (the request context is reset there, the cache is
  not).
- **DNS load and DoS bounds.** Every *new* address that claims a crawler UA and
  fails the CIDR check costs up to two queries (PTR, then A — plus AAAA with
  `ipv6=on`); repeats from that address are answered from the cache until the
  TTL runs out, so the negative cache bounds what a single source can generate.
  An attacker with many addresses (a botnet, or one IPv6 /64) can still force
  one PTR per address per `invalid` period and, by keeping up to 256 lookups in
  flight per worker, exhaust the concurrency cap: while it is full, further
  crawlers that rely on rDNS alone are simply not verified (their `geo_whitelist`
  404 stands — fail closed). Crawlers matched by a `waf_verified_bot` CIDR list
  are unaffected, since the CIDR check runs first and needs no DNS. So prefer the
  operators' published CIDR lists (see below) and use rDNS only for crawlers
  that publish none; keep the resolver local and caching. A PTR that matches a
  suffix but fails the forward confirmation is logged at `info` (visible only
  with `error_log … info`).
- **Counters.** `http_rdns_lookups` (PTR lookups started), `http_rdns_cache_hits`
  (decisions answered from the cache), `http_rdns_verified` / `http_rdns_failed`
  (outcomes of fresh lookups; failed includes timeouts, errors and requests over
  the concurrency cap). JSON `http.rdns_*`, Prometheus
  `heavybag_http_rdns_*_total`. Like every other `http_*` counter they are
  bumped once per client request: an internal-redirect hop still verifies
  (cache or a fresh lookup) but does not count.

#### Generating the verified-crawler list

[`modules/ngx_http_heavybag/tools/regen-verified-crawler.py`](modules/ngx_http_heavybag/tools/regen-verified-crawler.py)
(python3, stdlib only) converts the operators' published range JSON into the
plain CIDR file `waf_verified_bot` loads. Defaults to Google's
`https://developers.google.com/static/crawling/ipranges/common-crawlers.json`.
`--source NAME` (repeatable) selects named presets instead — `--list-sources`
prints each preset's name, class and URL. Two groups cover a whole class:
`crawler` (`google`, `google-special`, `bing`, `applebot`, `duckduckbot`,
`seznam`) and `ai_crawler` (`openai-gptbot`, `openai-searchbot`,
`openai-chatgpt-user`, `openai-adsbot`, `anthropic`, `perplexity-bot`,
`perplexity-user`, `duckassistbot`, `commoncrawl`, `mistral-user`,
`mistral-index`, `google-agent` — Google-Agent's Google-owned
`user-triggered-agents.json`, `claude-agent` — Claude-Agent's SAIL file
`https://claude.com/.well-known/sail`, read by an own fail-closed TOML-subset
parser, all prefix sets taken); an unknown name is a usage error. `--bing` is kept as an alias
that adds `bing` (to the Google default). `--url` fetches an explicit URL
instead of the default and may be combined with `--source` (a host other than
`developers.google.com` / `www.bing.com` also needs `--allow-host`);
`--input FILE` (repeatable) reads pre-downloaded files with no network access.
Generate one file per class: the `ai_crawler` list goes to
`waf_verified_bot ai_crawler <file>` (the generated header names the class).

```sh
# cron: refresh both lists; reload only if both runs succeeded AND a list
# actually changed (an unchanged prefix set leaves the file untouched)
T=modules/ngx_http_heavybag/tools/regen-verified-crawler.py
C=/etc/nginx/lists/verified-crawler.list A=/etc/nginx/lists/verified-ai-crawler.list
before=$(stat -c %Y "$C" "$A" 2>/dev/null)
python3 $T --source crawler    --output "$C" &&
python3 $T --source ai_crawler --output "$A" &&
[ "$(stat -c %Y "$C" "$A")" != "$before" ] &&
nginx -s reload
```

Every prefix is validated (`ipaddress`, strict, family must match its key) and
may be no broader than `--max-v4-prefix` (default `/16`) / `--max-v6-prefix`
(default `/32`) — a hijacked or broken source can never smuggle in `0.0.0.0/0`,
`::/0` or a `/1`. Every fetch is pinned per source: a preset only to its own
host (selecting one preset never opens another's host), a `--url` to
`developers.google.com` / `www.bing.com`; any other host, and any redirect to
another host or to plain HTTP, is refused unless that host is named with
`--allow-host HOST`. The
set is de-duplicated and sorted IPv4 then IPv6, and the file gets a header with
the sources, their `creationTime` and the generation time. It is **fail-closed**:
a malformed document or prefix, a too-broad prefix, a refused host, an empty
result, or fewer than `--min` prefixes
(default 50) aborts with exit 1 and leaves the existing list untouched; a good
result is written to a temp file and renamed into place atomically. If the
prefix set is unchanged (header-only differences such as the generation time or
a source's `creationTime` don't count), the existing file is left untouched
(same bytes and mtime, exit 0), so a wrapper can reload nginx only when the file
changed (md5 or mtime). Do not commit
a generated list into `lists/` — `lists/verified-crawler.list` is the test
fixture.

### Verdict variables (`$waf_country`, `$waf_reason`)

Two further `NOCACHEABLE` log variables sit alongside `$waf_type`, sharing the
same per-request verdict decision (so there is at most **one** geo lookup per
request even when geo blocking, the per-country counter and `$waf_country` are
all active):

| Variable | Value |
|---|---|
| `$waf_country` | The client's ISO-3166 two-letter geo country (or an IPFire special A1/A2/A3/T1/XD). Resolves to *not found* (`-` in logs) when no geo record exists or `waf_geo_db` is unset. |
| `$waf_asn` | The client's autonomous-system number (decimal) from the geo DB. *Not found* (`-`) when `asn==0`, no record, or `waf_geo_db` is unset. Shares the per-request geo lookup, so it costs no extra DB hit. |
| `$waf_reason` | The verdict token: `none` (allowed), `allowlist`, `blocklist`, `geo`, `geo_whitelist`, `flag`, `scanner_ua`, `empty_ua`, `scanner_path`, `asn`, `method`, `args`, `cookie`, `referer`, `fake_bot`, `rate_limit`, `spoof`, `verified_bot`. `allowlist` and `verified_bot` are **allow** tokens (an allowlist hit; a geo-whitelist miss lifted for a verified crawler by `waf_geo_whitelist_verified_bot`), like `none`. In `detect` mode it carries the *would-be* reason. |
| `$waf_ja4_hash` | The [JA4](https://github.com/FoxIO-LLC/ja4) TLS client fingerprint (`t13d1516h2_…_…`), computed at the TLS handshake. **Observability only — never blocks.** *Not found* on plain HTTP / non-TLS. Works for TCP-TLS (HTTP/1.1, H2) and QUIC/H3 (the `q…` form). |

```nginx
log_format waf '$remote_addr $status type=$waf_type '
               'country=$waf_country asn=$waf_asn reason=$waf_reason '
               'ja4=$waf_ja4_hash';
access_log /var/log/nginx/access.log waf;
```

### Descriptive UA variables (`$waf_ua_*`)

A second, independent UA layer parses the User-Agent into five more
`NOCACHEABLE` variables. It **only produces data** — it makes no blocking
decision; the consumer (config `map`/`if`/`return`) decides. The parse is lazy
(once per request) and allocation-free: four values are static enum-table
strings and the version is a zero-copy slice into the UA, charset-restricted to
`[0-9A-Za-z._-]` at the source (so it can never carry CR/LF/quote/control-char
injection into a log or response-header sink).

| Variable | Value |
|---|---|
| `$waf_ua_browser` | Browser/client family: `chrome`, `firefox`, `safari`, `edge`, `opera`, `operagx`, `yabrowser`, `samsung`, `vivaldi`, `headlesschrome`, `duckduckgo`, `huaweibrowser`, `ucbrowser`, `whale`, `msie`, `xiaomibrowser`, `sleipnir`, `androidbrowser`, `silk`, `curl`, `wget`, `ffmpeg`, `applecoremedia`, `libmpv`, `python`, `gohttp`, `java`, `okhttp` (`unknown` if none matched). Chromium-derivative tokens are detected **before** the bare `Chrome/` token. Brave/Arc ship a Chrome-identical UA and are reported as `chrome` (undetectable server-side). A bare `AppleWebKit/` without `Safari/` (WKWebView / webview) is `safari` only on an Apple OS (iOS/iPadOS/macOS/watchOS) and `androidbrowser` on Android; on any other OS it is not labelled safari (normally `unknown`). |
| `$waf_ua_browser_version` | The version token following the browser marker (e.g. `120.0.0.0`). *Not found* (`-`) when absent. Chromium froze the minor/patch at `0.0.0`, so only the major is reliable for Chromium browsers. |
| `$waf_ua_category` | Device class `mobile`/`tablet`/`pc`/`tv`/`console`, **overridden** by the threat class `scanner`/`ai-crawler`/`crawler`/`bot` when `$waf_type` matched one. `unknown` otherwise. |
| `$waf_ua_vendor` | `apple`/`google`/`microsoft`/`mozilla`/`yandex`/`samsung`/`opera`/`huawei`/`naver`/`duckduckgo`/… plus crawler-vendor attribution (Googlebot→`google`, bingbot→`microsoft`, Baiduspider→`baidu`, …). `unknown` otherwise. |
| `$waf_ua_is_spoofed` | `"1"` when the UA contradicts the TLS/network evidence, else `"0"`. Two signals OR'd: **(a) JA4** — a TLS request whose JA4 coarse family (looked up in `waf_ja4_list`) contradicts the family the UA browser should present (the unforgeable, HTTPS-only half); **(b) CIDR** — a UA claiming a verified-bot class whose client IP is outside that class's `waf_verified_bot` range. Both signals are conservative (an unknown/ambiguous JA4 or an unmapped browser never triggers). |

```nginx
waf_ja4_list /etc/nginx/lists/ja4.list;     # optional; enables the JA4 spoof half

log_format waf_ua '$remote_addr browser=$waf_ua_browser ver="$waf_ua_browser_version" '
                  'cat=$waf_ua_category vendor=$waf_ua_vendor '
                  'spoofed=$waf_ua_is_spoofed';

# Example: drop obvious UA spoofing at the edge (config decides, not the module)
if ($waf_ua_is_spoofed) { return 403; }
```

> **Operator caveat (advisory variable):** do **not** gate authentication/access
> decisions on `$waf_ua_is_spoofed` on plain-HTTP or untrusted-`X-Forwarded-For`
> deployments. The CIDR half is only trustworthy behind a correctly-configured
> `set_real_ip_from`/trusted-proxy (it shares the exact trust boundary as the
> existing fake-bot block, CWE-290); the JA4 half (HTTPS-only) is the unforgeable
> one. Known UA-only blind spots: Brave/Arc (Chrome-identical UA), and
> iPadOS/visionOS desktop-Safari masquerade.

### Detect mode & config-level blocking

`waf detect;` (and `waf_stream detect;`) runs every check but **lets the request
through**, recording what it *would* have blocked in the `would_block[reason]`
counters (see [Statistics](#statistics--status-endpoint)). Use it to size a new
policy against live traffic before flipping to `enforce`:

```nginx
waf detect;            # observe only; nothing is blocked
waf_geo_block CN RU;   # would-be 403s land in would_block[geo], not blocked[geo]
```

For blocking decisions the module itself does not make, drive them from the
log variables at the **config** level with a `map` (cheaper and more flexible
than chained `if`s). For example, deny by UA class and surface a would-be geo
verdict without the built-in 403:

```nginx
# map the classification/verdict to a deny flag, then act on it once
map $waf_type $waf_deny {
    default      0;
    scanner      1;
    ai-crawler   1;          # block AI crawlers at the edge, say
}

server {
    waf detect;              # the module observes; the map enforces
    if ($waf_deny) { return 403; }
}
```

Prefer a `map` over `if ($waf_country = CN)` chains: `map` is evaluated once,
lazily, and composes cleanly with `$waf_asn` / `$waf_reason` / `$waf_ja4_hash`.

### Geo / reputation

The geo database is the **IPFire location** database (`location.db` format, read by the embedded nanolibloc adaptation — no libloc library dependency). Fetch and decompress it:

```sh
curl -fsSL -o geodb/location.db.xz \
    https://location.ipfire.org/databases/1/location.db.xz
xz -dk geodb/location.db.xz       # -> geodb/location.db
```

Reputation is evaluated in this fixed order (allowlist wins over everything;
the first deny wins):

1. **allowlist** match → allow (short-circuit).
2. **blocklist** match → 403 (`static blocklist`).
3. **no geo record** → allow — **unless** a whitelist is set, then 404
   (`geo not whitelisted`).
4. **geo network flag** match (`flag_mask`) → 403 (`network flag`). Applies in
   both block and whitelist modes.
5. **ASN** match (`waf_asn_block`) → 403 (`asn`). `asn==0` / no record fails
   open. Applies in both block and whitelist modes.
6. **special-source country** match → 403 (`network flag`). The IPFire special
   codes that `waf_flag_block` maps from network flags (A1/A2/A3/T1/XD — see
   the mapping below) are matched here against the source CC, **before** the
   country decision and in **both** block and whitelist modes — so a flagged
   source is denied even from an otherwise-whitelisted country.
7. **geo country**:
   - **block mode** (`waf_geo_block`): country in the block list → 403
     (`geo country`).
   - **whitelist mode** (`waf_geo_whitelist`, which *wins* when set): country
     **not** in the allow list → 404 (`geo not whitelisted`); `block_cc` is
     not consulted for the country decision.

```mermaid
flowchart TB
    IN(["client IP (sa)"]) --> AL{"allowlist match?"}
    AL -- yes --> ALLOW(["DECLINED — allow (short-circuit)"])
    AL -- no --> BL{"blocklist match?"}
    BL -- yes --> F403B["403 · static blocklist"]
    BL -- no --> DB{"waf_geo_db set?"}
    DB -- no --> ALLOW
    DB -- yes --> REC{"geo record found?"}
    REC -- "no record" --> WLM1{"whitelist mode?"}
    WLM1 -- yes --> N404A["404 · geo not whitelisted"]
    WLM1 -- no --> ALLOW
    REC -- found --> FLAG{"network flag match? (flag_mask)"}
    FLAG -- yes --> F403F["403 · network flag"]
    FLAG -- no --> ASN{"ASN in waf_asn_block? (asn=0 fails open)"}
    ASN -- yes --> F403A["403 · asn"]
    ASN -- no --> FCC{"special-source CC? (A1/A2/A3/T1/XD)"}
    FCC -- yes --> F403C["403 · network flag"]
    FCC -- no --> MODE{"whitelist or block mode?"}
    MODE -- "whitelist (wins)" --> WLM2{"country in allow list?"}
    WLM2 -- yes --> ALLOW
    WLM2 -- no --> N404B["404 · geo not whitelisted"]
    MODE -- block --> BLK{"country in block list?"}
    BLK -- yes --> F403G["403 · geo country"]
    BLK -- no --> ALLOW
```

The flag / ASN / special-source-CC steps run **before** the country decision
and apply in **both** modes, so a flagged or blocklisted source is denied even
from an otherwise-whitelisted country.

On the HTTP head, `waf_geo_whitelist_verified_bot on` can lift a
`geo not whitelisted` 404 (either branch) for a CIDR-verified crawler, after
this whole order has run — see
[Verified crawlers and the geo whitelist](#verified-crawlers-and-the-geo-whitelist).
The shared reputation order above is unchanged, and the stream / mail heads
never lift it.

The code split is deliberate: **403** for an explicit deny (blocklist / flag /
geo-block), **404** for a whitelist miss — hide the resource so the client
cannot tell it is geo-gated. A geo-DB miss in whitelist mode is also a 404.
The CIDR blocklist and the network-flag check still run **first**, so a
flagged or blocklisted IP is denied even from a whitelisted country.

The database is `mmap`'d read-only and `munmap`'d on reload, so updating
it is a config reload — replace `geodb/location.db` atomically and run
`nginx -s reload` (no restart needed for a DB swap).

#### Signature verification (load-time, fail-closed)

The `location.db` is **cryptographically verified at load time**, every config
parse/reload, before any block offset in it is trusted. libloc embeds an
**ECDSA P-521 / SHA-512** signature in the database header; heavybag reproduces
libloc's `loc_database_verify` with OpenSSL (already linked for JA4 — **no
libloc dependency**) against the **pinned IPFire signing public key**
(secp521r1, stable since 2019), which is compiled into the module — there is no
directive and no opt-out.

The check is **mandatory and fail-closed**: an **unsigned**, **tampered**, or
**truncated/corrupted** DB — or any OpenSSL error — makes `ngx_http_heavybag_geo_open`
return `NGX_CONF_ERROR`, so **`nginx -t` fails and nginx refuses to start or
reload** (the previous config keeps running on a failed reload). The signature
is dual-slot for key rotation: either slot validating is accepted, and neither
is forgeable without IPFire's private key. A genuine **key rotation (multi-year
horizon) requires rebuilding this module** with the new pinned key.

Cost is **config-time only** — one SHA-512 pass over the DB (~60 MB today) per
load/reload, with **zero request-path impact**. Oversized files are rejected by
a size cap (512 MiB) before `mmap`, so a hostile or runaway DB cannot stall a
reload by being hashed first.

`waf_flag_block` is a convenience: each flag also adds the corresponding
IPFire special country code to the block list (`anonymous-proxy`→A1,
`satellite`→A2, `anycast`→A3, `drop`→XD). `tor` adds only the T1 country
code (Tor exits carry no dedicated flag bit). Note: the public IPFire DB
does not populate every special CC (e.g. Tor/T1 is typically absent).

### Client IP behind a proxy

With `waf_trusted_proxy` set and an `X-Forwarded-For` header present, the
`POST_READ` handler derives the canonical client address from XFF — but
**only** when the socket peer is itself a trusted proxy. Otherwise the
socket peer is used. The reputation check runs against this canonical
address.

### Mail (SMTP) protection

The stock `ngx_mail` proxy authenticates connections against an `auth_http`
endpoint. This module serves that endpoint: it reads the `Client-IP`
request header (the real SMTP peer, injected by `ngx_mail` from
`s->connection->addr_text`), runs the shared `reputation_check`, and returns a
header-only response.

`Client-IP` is a plain request header, so it is only as trustworthy as the
caller that sent it — see the trust model below before deploying.

- **Allow:** `Auth-Status: OK` + `Auth-Server`/`Auth-Port` (from
  `waf_mail_backend`). Both are mandatory; if `waf_mail_backend` is unset the
  response is sent without them and an error is logged, so `ngx_mail` rejects
  the session.
- **Deny:** `Auth-Status: <reason>` — `ngx_mail` prepends its SMTP error
  code, e.g. `535 5.7.0 static blocklist`.
- **Fail-open:** missing/unparseable `Client-IP` from an *authenticated* caller
  → allow + a warning log, so a format error cannot break the whole mail flow.
  This is the `waf_mail_failopen on` default; see the directive table for the
  full consequence and how to flip it.
- **Rate limit:** the mail head also runs the shared per-IP token-bucket
  limiter — any `waf_rate_limit` rule on the auth `location` applies. Over the
  limit it answers `Auth-Status: rate limit` and bumps the same
  `http_blocked_rate_limit` / `http_resp_429` counters as the HTTP head.
  Requires a `waf_rate_zone` declared in `http{}` (else it fail-opens). An
  address matched by `waf_allowlist` (with the default `full` scope) skips the
  rate stage entirely, exactly as on the HTTP head — a trusted relay is never
  throttled by its own auth traffic.
- **Accounting:** the mail head is a first-class citizen of the exported
  invariant `requests_total == allowed + Σ blocked` — it moves the same global
  `http_*` counters as the HTTP head (there is no per-vhost slot for it, and no
  separate `mail_*` counters). The two unjudged edges above (fail-open allow,
  and the `waf_mail_failopen off` deny) reach no verdict and are deliberately
  not counted.

#### Trust model: who may dictate the judged address

`Client-IP` is attacker-controllable for anyone who can reach the endpoint. The
loopback/unix peer test alone is a **topology filter, not an authenticator**: on
a host that runs any other local process, that process can `connect()` to the
endpoint and forge a `Client-IP` to pick its own WAF verdict. The endpoint
therefore authenticates the caller with a shared secret:

- Set `waf_mail_trusted_secret <token>;` on the auth `location`, and
  `auth_http_header X-WAF-Key "<token>";` in the `mail{}` block, so `ngx_mail`
  attaches it to every auth request.
- The forwarded `Client-IP` is honoured **only** when both hold: the peer is
  loopback/unix (kept as the cheap first filter) **and** `X-WAF-Key`
  constant-time-matches the configured secret.
- **Default is fail-closed.** No secret configured, header missing, value
  mismatched, or a remote peer → `Client-IP` is ignored and the *real*
  connection peer is judged, with a warning naming the specific reason.

Without a configured secret the endpoint still works, but every session is
judged on the mail proxy's own loopback address — effectively disabling
per-sender reputation for mail. Use a high-entropy token (`openssl rand -hex
32`) and treat `nginx.conf` as secret-bearing. An empty token is rejected at
config time.

```nginx
http {
    server {
        listen 127.0.0.1:8081;
        waf off;                                    # the endpoint judges for itself
        location = /waf-mail-auth {
            waf_mail_auth;
            waf_mail_backend         127.0.0.1 2526;
            waf_mail_trusted_secret  <token>;
        }
    }
}

mail {
    auth_http         127.0.0.1:8081/waf-mail-auth;
    auth_http_header  X-WAF-Key "<token>";
}
```

```mermaid
sequenceDiagram
    participant C as SMTP client
    participant M as ngx_mail proxy
    participant A as heavybag auth_http
    participant R as reputation core
    participant B as upstream MTA

    C->>M: connect + AUTH
    M->>A: auth request (Client-IP = real SMTP peer)

    alt peer is loopback / unix AND X-WAF-Key matches waf_mail_trusted_secret
        Note over A: judge the Client-IP address
        Note over A: Client-IP missing / unparseable -> Auth-Status OK (waf_mail_failopen on, warn)
    else no secret / key missing or wrong / remote peer (fail-closed)
        Note over A: ignore Client-IP, judge the connection peer (warn)
    end

    A->>R: reputation_check(sa)  (+ per-IP rate limit)

    alt reputation deny
        R-->>A: forbidden ({reason})
        A-->>M: Auth-Status {reason}
        M-->>C: 535 5.7.0 {reason}
    else rate limit exceeded
        A-->>M: Auth-Status rate limit
        M-->>C: 535 ... rate limit
    else allow (+ waf_mail_backend set)
        R-->>A: allow
        A-->>M: Auth-Status OK + Auth-Server / Auth-Port
        M->>B: proxy the session
    end
```

**Critical:** the `auth_http` `location` must be on a server/location with
`waf off`. Otherwise the HTTP `PREACCESS` handler runs against the
*connection* peer (the loopback mail proxy) and can 403 the auth request
before the content handler runs. With `waf off`, `PREACCESS`/`POST_READ`
skip, but the content handler's `reputation_check` still uses the
location's `waf_blocklist`/`waf_geo_*` data (reputation is independent of
the `waf` flag). Bind the endpoint to `127.0.0.1` so it cannot be called
externally.

### Stream (L4) protection

The third head, `ngx_stream_heavybag_module`, guards **raw TCP/UDP** stream
connections — not application traffic. It ships in the *same* `.so` as the
HTTP module (one `load_module`, see [the build descriptor](modules/ngx_http_heavybag/config));
nginx must be built `--with-stream` (it is, in this repo).

At the stream `ACCESS` phase it runs the shared `reputation_check` on the
connection **peer** (`s->connection->sockaddr`) and closes the connection
(`NGX_STREAM_FORBIDDEN`) on any non-allow verdict. There is **no
X-Forwarded-For at L4** — the peer address is used verbatim (already rewritten
by the stream realip / `proxy_protocol` machinery if you configured it).
Trusted-proxy / XFF handling is HTTP-only.

The directives live in the `stream` / `server` (stream) context and reuse the
same reputation/geo semantics as the HTTP head:

| Directive | Args | Purpose |
|---|---|---|
| `waf_stream` | `off`\|`detect`\|`enforce` (alias `on`) | Mode for the stream `ACCESS` handler. `detect` allows the connection but bumps `stream_would_block[reason]`. **Fail-closed:** unset defaults to `enforce`. |
| `waf_geo_db` | `<path>` | IPFire `location.db` for this stream head (mmap'd read-only). |
| `waf_geo_block` | `<CC> …` | Block these countries → connection dropped. |
| `waf_asn_block` | `<ASN> …` | Block these autonomous systems → connection dropped. |
| `waf_geo_whitelist` | `<CC> …` | Allow only these countries (and known IPs); else dropped. Wins over `waf_geo_block`. |
| `waf_flag_block` | `<flag> …` | Block by libloc network flag (`anycast`, `anonymous-proxy`, …), plus the `unknown` pseudo-flag. Same semantics as the HTTP head, including the **one policy unit** override rule and the off-by-default `unknown` token — see the [HTTP directive table](#directives). |
| `waf_blocklist` | `<cidr>` | Statically deny this network. Repeatable. |
| `waf_allowlist` | `<cidr>` | Allow this network, short-circuiting reputation — including the L4 rate limit below. The stream head has no `waf_allowlist_scope` directive and always applies the `full` scope. Repeatable. |
| `waf_stream_rate_limit` | `rate=Nr/s\|Nr/m\|Nr/h [burst=N] [for_geo=CC,…]` | Per-IP token-bucket limit at L4; over the limit → connection dropped. Same syntax/semantics as the HTTP `waf_rate_limit`; **the backing zone is the HTTP head's `waf_rate_zone`**, so a `waf_rate_zone` must be declared in `http{}` (if absent the check fail-opens). Detect-mode-aware (`stream_would_block[rate_limit]`). |

There is no UA / scanner / spoofing in the stream head — L4 has no headers or
request line; it is pure IP reputation. A denied verdict is logged as
`heavybag: stream reputation block (<reason>)`.

```nginx
stream {
    waf_geo_db     /etc/nginx/geodb/location.db;
    waf_flag_block anycast;

    server {
        listen        9000;
        waf_stream    on;
        waf_blocklist 203.0.113.0/24;   # dropped at the ACCESS phase, pre-proxy
        proxy_pass    backend:5432;     # e.g. shield a database / SMTP / game port
    }
}
```

### Rate limiting (token bucket)

The one stateful feature: a fixed-size, **lock-free**, open-addressed per-IP
table in a single shared zone — modelled on the per-country counter table, not
nginx's `limit_req` (rbtree + mutex). Each slot holds a 64-bit key (FNV-1a of
the client address) and a 64-bit packed token-bucket state, mutated only with
bounded atomic compare-and-swap. No locks, no slab churn on the hot path.

**Algorithm — token bucket (leaky-bucket / smooth rate).** Each rule has a
steady refill `rate`, a `burst` capacity and a period. A request consumes one
token; refill is continuous (`added = elapsed_ms × rate ÷ period`). Empty
bucket → deny (HTTP **429**, no `Retry-After`; the L4 head drops the
connection; the mail head answers `Auth-Status: rate limit`). A fresh slot
starts **full** (a full burst is allowed immediately).

```nginx
http {
    waf_rate_zone size=16m;            # ONE zone, declared before any use

    server {
        location /api/ {
            waf_rate_limit rate=10r/s burst=20;        # default rule
            waf_rate_limit rate=2r/s  burst=5 for_geo=CN,RU;  # stricter for CN/RU
        }
        location /login {
            waf_rate_limit rate=5r/m burst=3;          # 5/min, allow a burst of 3
        }
    }
}
```

**`rate` syntax:** `Nr/s`, `Nr/m`, `Nr/h` (per second / minute / hour). `burst`
defaults to one period's worth (`N`). Internally rates are fixed-point
(×1000) so a slow rate such as `1r/h` does **not** truncate to zero. `rate`
and `burst` are each capped at ~4.29M so the 64-bit refill math provably never
overflows.

**`for_geo` (reputation-aware).** A rule with `for_geo=CC,…` applies only when
the client's geo country (from `waf_geo_db`) is in the list; the first matching
`for_geo` rule wins, otherwise the single default rule (no `for_geo`) applies.
With no geo DB — or an IP with no geo record — only the default rule can match.
At most one default rule per location.

**One bucket per IP, shared everywhere.** There is a *single* zone keyed by the
client IP **only** — not by location or rule. Every `waf_rate_limit` /
`waf_stream_rate_limit` across all locations, plus the L4 and SMTP-auth heads,
share the *same* per-IP bucket; each call merely applies its own rate/burst to
it. This is an intentional unified per-IP budget across L4+L7, not a
per-endpoint limit (use separate endpoints' rules to tune the rate, not to get
separate buckets).

**IPv6 is keyed on the /64 prefix** (the low 64 bits are an attacker-rotatable
host part, so per-/128 keying would be trivially evaded). IPv4 and v4-mapped
IPv6 share one key. Intra-/64 collateral throttling is the intended
anti-evasion default.

**Eviction-on-full, never a silent drop.** When the probe window is full the
oldest slot is taken over rather than dropping the sample — a saturating
attacker evicts *itself* and the limit stays live for every active IP. A lost
eviction race fails **open** (never a false ban); the `rate_overflow` /
`heavybag_rate_overflow_total` counter exposes saturation.

**Fail-open contract.** A missing zone, an unsupported address family, or CAS
starvation all return *allow* — the limiter never produces a false-positive
ban. Stream rate limiting therefore needs `waf_rate_zone` declared in `http{}`;
without it the L4 check silently fail-opens.

**Trusted client IP.** The limit keys on the same canonical client address the
rest of heavybag uses: the socket peer, or the `X-Forwarded-For` client **only**
from a `waf_trusted_proxy` (HTTP), or the mail proxy's `Client-IP` **only** from
a loopback/unix peer (SMTP-auth). A spoofed `X-Forwarded-For` from an untrusted
peer cannot earn a fresh bucket.

**Reload.** The token state lives in the shm zone and is **preserved** across a
`nginx -s reload` (live limits are not reset). Resizing `waf_rate_zone`
requires a full restart (nginx shm size-conflict). A binary swap needs
stop+start (a reload does not reload module code).

A rate-limit verdict surfaces as `$waf_reason=rate_limit` and is counted in
every status format (`http_blocked_rate_limit`, `http_resp_429`,
`stream_denied_rate_limit`, `rate_overflow`, and their `would_block` variants in
detect mode).

### Statistics / status endpoint

`waf_status;` turns a `location` into a lock-free statistics endpoint, analogous
to `stub_status`. All workers share **one** always-on shared-memory zone of
`ngx_atomic_t` counters; the request hot path only ever does an atomic add (no
slab, no rbtree, no mutex), and the counters are **bounded by construction**
(a closed-set country table, a config-time per-vhost array) — never per-IP.

The handler runs in the **content phase**, *after* the access phase, so an
`allow`/`deny` on the location is enforced before any counter is rendered.
Restrict it — the endpoint exposes operational counters only (no client IPs,
no PII), but it should not be world-readable:

```nginx
location /waf/stat {
    waf_status;
    allow 127.0.0.1;
    allow 10.0.0.0/8;     # your monitoring network
    deny  all;
}
```

The **last path segment** selects the format (default `plain`); only `GET` and
`HEAD` are accepted (else `405`):

| URL | Format | Content-Type |
|---|---|---|
| `/waf/stat/plain` (or any unknown suffix) | `stub_status`-style `key value` lines | `text/plain` |
| `/waf/stat/json` | nested JSON object (RFC 8259) | `application/json` |
| `/waf/stat/prometheus` | Prometheus text exposition | `text/plain` |

```console
$ curl -s http://127.0.0.1/waf/stat/prometheus | head
heavybag_up 1
heavybag_uptime_seconds 3812
heavybag_http_requests_total 19443
heavybag_http_blocked_total{reason="blocklist"} 51
heavybag_http_blocked_total{reason="scanner_path"} 1208
heavybag_http_blocked_flag_total{flag="anycast"} 17
heavybag_country_blocked_total{country="CN"} 904
```

What is tracked: global HTTP verdict counters (requests / allowed / allowlist
hits / verified-crawler geo-whitelist bypasses (`http_verified_bot_geo_bypass`,
json `http.verified_bot_geo_bypass`, `heavybag_http_verified_bot_geo_bypass_total`) /
blocked-per-reason), the forward-confirmed reverse DNS operation counters
(`http_rdns_lookups` / `http_rdns_cache_hits` / `http_rdns_verified` /
`http_rdns_failed`, json `http.rdns_*`, `heavybag_http_rdns_*_total`; see
[Forward-confirmed reverse DNS](#forward-confirmed-reverse-dns-waf_verified_bot_rdns)), the **`would_block`-per-reason** counters bumped by
`detect` mode (`http_would_block_*` / `heavybag_http_would_block_total{reason=…}`),
the scanner-path 404/403/444 split, response-code
counters, the `$waf_type` UA distribution, the descriptive **`$waf_ua_category` distribution** (`http_ua_cat_*` / `heavybag_ua_cat_total{category=…}`) and the **`$waf_ua_is_spoofed` count** (`http_ua_spoofed` / `heavybag_ua_spoofed_total`), the per-flag breakdown, a bounded
open-addressed **per-country** table (total + blocked, with a `cc_overflow`
guard), a **per-vhost** block breakdown (labelled by `server_name`), the STREAM
(L4) globals (`stream_connections_total` / `stream_allowed` /
`stream_denied`-per-reason, plus `stream_would_block`-per-reason), and a geo-DB
health block (network count + mapped size only — **never** the database path).
The `asn` and `method` reasons render automatically in every per-reason loop
(blocked, would_block, per-vhost) across all three formats. When nginx is built with
`--with-http_stub_status_module`, the core connection table
(`active`/`reading`/`writing`/`accepted`/…) is re-exported too.

The per-flag breakdown (`heavybag_http_blocked_flag_total{flag=…}`, plain
`http_flag_*`, json `flags`) counts per matched flag **bit**, not per request:
a request matching two bits bumps two slots, and a flag verdict that carries no
bit (the `unknown` deny of `waf_flag_block`, or a `flag_cc` code such as Tor's
`T1`) bumps none, so the per-flag sum is not reconcilable with
`heavybag_http_blocked_total{reason="flag"}`.

**Metric names differ by format.** The `plain` output uses flat keys
(`http_requests`, `http_resp_429`, `http_blocked_blocklist`, …); `prometheus`
uses labelled metric families (`heavybag_http_requests_total`,
`heavybag_http_responses_total{code="429"}`,
`heavybag_http_blocked_total{reason="blocklist"}`, …); `json` nests the same
counters under typed objects. The per-reason set (including `asn`, `method`,
`rate_limit`) renders automatically in all three.

All attacker-influenceable bytes (geo-DB country codes, `server_name` values)
are **escaped unconditionally** at the serializer boundary — JSON per RFC 8259,
Prometheus label values per the text-exposition rules — so a hostile geo
database or an odd `server_name` cannot break or inject into the output.

Counters live in the shm zone, so they **survive `nginx -s reload`** as long as
the `server{}` count is unchanged (the zone size is derived from it; changing
the count forces a fresh segment and resets the counters). A rebuilt `.so`
still needs a full stop+start — `-s reload` does not reload module code.

### Example configuration

A complete, runnable example lives in [`sandbox/nginx.conf`](sandbox/nginx.conf).
It wires up all three heads: heavybag on a public HTTP/2 + HTTP/3 server
(ports 8080/8443) with the four UA lists loaded, an `X-WAF-Type $waf_type`
test header, and a `location = /geo-whitelist` demoing whitelist mode; a
localhost-only `auth_http` endpoint (8081); two SMTP heads — an inbound MX
(`smtp_auth none`, pure IP reputation) and a submission listener (STARTTLS +
SMTP AUTH); and a `stream {}` block with two L4 servers (`:9090` blocklisted
→ dropped, `:9091` allowlisted → proxied). The sandbox uses high ports
(2525/5870, 8080/8443/9090) because the test nginx runs unprivileged;
**production binds 25/587** (needs root or `CAP_NET_BIND_SERVICE`).

Minimal HTTP example:

```nginx
load_module .../sandbox/modules/ngx_http_heavybag_module.so;

http {
    waf               on;
    waf_bot_block     on;
    waf_scanner_list  /etc/nginx/lists/scanners.list;

    # UA classification ($waf_type) — always on, blocking is separate
    waf_scanner_ua_list /etc/nginx/lists/scanner-ua.list;
    waf_ai_crawler_list /etc/nginx/lists/ai-crawler.list;
    waf_crawler_list    /etc/nginx/lists/crawler.list;
    waf_bot_list        /etc/nginx/lists/bot.list;

    waf_geo_db        /etc/nginx/geodb/location.db;
    waf_geo_block     CN RU;                 # block mode (403); or, instead:
    # waf_geo_whitelist HU DE;               # allow-only mode (else 404)
    waf_flag_block    anycast anonymous-proxy;
    waf_trusted_proxy 127.0.0.1;

    server {
        listen 443 ssl;
        listen 443 quic reuseport;
        http2  on;
        # ...
        location / {
            add_header Alt-Svc    'h3=":443"; ma=86400';
            add_header X-WAF-Type $waf_type always;   # surface the class
        }
    }
}
```


### Smoke tests

Against the running sandbox (`sandbox/sbin/nginx -p <abs>/sandbox/ -c
<abs>/sandbox/nginx.conf`). `waf_trusted_proxy 127.0.0.1` lets the loopback
tester spoof the client IP via `X-Forwarded-For` for the geo checks.

```sh
# --- UA classification ($waf_type via the X-WAF-Type test header) ---------
curl -sI -A 'Googlebot/2.1'        localhost:8080/ | grep -i x-waf-type  # crawler
curl -sI -A 'GPTBot/1.0'           localhost:8080/ | grep -i x-waf-type  # ai-crawler
curl -sI -A 'python-requests/2.0'  localhost:8080/ | grep -i x-waf-type  # bot
curl -so/dev/null -w '%{http_code}\n' -A 'sqlmap/1.5' localhost:8080/    # 404 (scanner)
curl -so/dev/null -w '%{http_code}\n' -H 'User-Agent;' localhost:8080/    # 404 (empty)

# --- geo whitelist (location = /geo-whitelist allows HU DE) ----------------
curl -so/dev/null -w '%{http_code}\n' -H 'X-Forwarded-For: 84.206.34.1' \
     localhost:8080/geo-whitelist        # 200  (HU, whitelisted)
curl -so/dev/null -w '%{http_code}\n' -H 'X-Forwarded-For: 12.0.0.1' \
     localhost:8080/geo-whitelist        # 404  (US, not whitelisted)
curl -so/dev/null -w '%{http_code}\n' -H 'X-Forwarded-For: 1.2.4.8' \
     localhost:8080/                     # 403  (CN, block mode at /)

# --- stream (L4) head ------------------------------------------------------
curl -so/dev/null -w '%{http_code}\n' --max-time 5 127.0.0.1:9091/  # 200 (allowlisted -> proxied)
curl -so/dev/null -w '%{http_code}\n' --max-time 5 127.0.0.1:9090/  # 000, exit 56 (blocklisted -> dropped)
```

To pick known-country test IPs, build the geo oracle and query the DB:
`cc -O2 -o /tmp/loctest reference/loctest.c && /tmp/loctest geodb/location.db 8.8.8.8`
(prints `CC=`, `flags=` — note `flags=0x0004` is `anycast`, which the flag
check denies *before* the country decision).

### Unit tests & coverage

Beyond the smoke tests, the module ships a C unit suite (the `ctest.h`
framework — *not* CMake's CTest) over the reputation core, scanner/UA
matching, the UA parser, JA4, the rate limiter, geo, and the status endpoint.

```sh
ctest --test-dir build                                       # 14 suites of record
bash modules/ngx_http_heavybag/tests/unit/run-unit-tests.sh  # the raw unit runner
```

The same runner also executes the offline test of
`tools/regen-verified-crawler.py` (`tests/unit/test-regen-verified-crawler.py`,
fixture JSON only, no network) when `python3` is available.

<details>
<summary><b>Line + branch coverage (gcov, reachable-100%)</b></summary>

Coverage is **opt-in** and self-contained — no `lcov` dependency, gcov text
only (install `lcov` for an HTML report). Clear the stale counters first so the
recorded line numbers match the current sources, then run with
`HEAVYBAG_COVERAGE=1`:

```sh
rm -f /tmp/heavybag-test-*.gc*
HEAVYBAG_COVERAGE=1 bash modules/ngx_http_heavybag/tests/unit/run-unit-tests.sh
```

The runner builds each suite with `--coverage`, then post-processes
`gcov -b -t` (annotated source on **stdout**, so two suites compiling the
*same* translation unit don't overwrite each other's `.gcov`). The filter is:

- **exclude-aware** — it reads `LCOV_EXCL_LINE` / `LCOV_EXCL_START..STOP` /
  `LCOV_EXCL_BR_LINE` markers straight from the source text and drops those
  lines/branches from the denominator;
- **double-stem union** — a line is *covered* if it executed in **any** suite
  (`heavybag_ja4.c` builds in both the core and the extractor suite,
  `heavybag_match.c` in both the PCRE2 and the PCRE1 arm). A line that is
  `#####` in one stem and `-` (not compiled) in the other is still uncovered —
  a 3-state merge, not a naive `comm`;
- **branch metric = "reached"** — gcov's *Branches executed* (a never-executed
  branch is uncovered). A one-directional defensive branch that is reached but
  only ever taken one way is **not** counted as a hole.

**Philosophy — reachable 100%.** Every line a unit test *can* drive is covered;
lines that are structurally unreachable from a unit test (allocation-OOM,
`EVP_*` fail-closed paths, lost compare-and-swap races, the test shim itself)
are marked `LCOV_EXCL_*`, so they leave the denominator and the exclusion is
auditable in the diff. The report then reads a clean 100/100 on real code:

```
heavybag_ja4.c         line 100.00% (190/190)  branch 100.00% (167/167)
heavybag_ua_parse.c    line 100.00% (254/254)  branch 100.00% (379/379)
heavybag_rate.c        line 100.00% (101/101)  branch 100.00% (63/63)
heavybag_geo.c         line 100.00% (47/47)    branch 100.00% (27/27)
heavybag_match.c       line 100.00% (143/143)  branch 100.00% (124/124)
heavybag_status.c      line 100.00% (17/17)    branch 100.00% (14/14)
heavybag_reputation.c  line 100.00% (78/78)    branch 100.00% (68/68)
```

Coverage is for **measuring, not gating** — a suite's exit code is its
pass/fail, not the percentage. The ThreadSanitizer stress pass over the
lock-free rate limiter and status counters is a separate opt-in
(`HEAVYBAG_TSAN=1`, ~4 s — kept out of the default gate).
</details>

### Stress & load testing

The correctness suite proves *what* the WAF decides; the stress campaign measures
the *cost* of deciding and proves the lock-free counters/buckets stay consistent
under genuine concurrency. It is reproducible by construction (deterministic
committed URL corpus, baked nginx-side config, machine-relative ratios). See the
operational guide [`docs/stress-testing.md`](docs/stress-testing.md) (install, run,
read results, troubleshoot) and the results ledger [`docs/stress-campaign.md`](docs/stress-campaign.md).

<details>
<summary><b>Scenarios, tools, and the correctness gate</b></summary>

Five scenarios across all three heads (HTTP / stream / mail), driven by **h2load**
(nghttp2, H1/H2/H3) and **wrk2** (Gil Tene's constant-arrival fork):

| ID | Measures | Tool | Gate |
|---|---|---|---|
| S1 | enforce-vs-`waf off` req/s ratio + latency distribution | h2load | — |
| S2 | rate-limiter accuracy (429-share vs theory) | wrk2 `-R` | — |
| S3 | **counter correctness under concurrent load** | h2load + curl | **yes** |
| S4 | CPU% / RSS under a warmup→burst→cooldown profile | h2load | — |
| S5 | long-run RSS/fd trend + reload cycling (opt-in) | h2load | leak |

The S3 gate asserts, on the status-endpoint counter delta around a concurrent
mixed-load window:

```
HTTP:   Δhttp_requests_total      == Δhttp_allowed   + Σ Δhttp_blocked[reason]
STREAM: Δstream_connections_total == Δstream_allowed + Σ Δstream_denied[reason]
MAIL:   wire-only (Auth-Status OK/deny) — the mail head moves no status counter
```

The HTTP head and the stream head share one `waf_rate` shm zone, so loading both
at once with `worker_processes ≥ 2` is the real lock-free race the TSan
micro-bench only approximates.

```sh
# smoke gate (~10s/scenario; pass/fail = S3 invariants)
bash modules/ngx_http_heavybag/tests/run-stress-tests.sh --quick
#   or: ctest --test-dir build -R heavybag_stress

# full reference run; opt-in soak
bash modules/ngx_http_heavybag/tests/run-stress-tests.sh
HB_STRESS_SOAK_OPT_IN=1 HB_SOAK_DUR=3600 ctest --test-dir build -R heavybag_soak
```

The load tools are probed at start: missing h2load → the harness exits 2
(CTest SKIPPED); a non-`-R` `wrk` → S2 SKIPs; an h2load without QUIC → the H3
dimension SKIPs. Per-run artifacts (counter deltas, CPU/RSS timeseries, HDR
histograms, `summary.json`) land under `tests/corpus/.stress/` (gitignored).
</details>

<details>
<summary><b>Live production measurements (2026-06-23, example.com edge)</b></summary>

Black-box load test of the **live** edge (`example.com` → 203.0.113.10, the
Apache-cloaked heavybag, OpenSSL-QUIC build) from a separate host over a network
path narrower than the box's own uplink. Load tools: **h2load**
(H1/H2) and **vegeta** (open-loop constant arrival — the only one of the two that
reports true percentiles). Target is `GET /` → nginx **404**: the full WAF
pipeline runs at `http{}` level, then a static 404 with **no upstream**, so the
numbers isolate WAF + nginx + TLS, not any backend. The body is 274 B, so
bandwidth never binds.
Server CPU was sampled mid-load with `mpstat`/`pidstat` over ssh.

**Rate limiter — `rate=30r/s burst=50` matching the generator's source.**
vegeta constant arrival from a non-allowlisted public source:

| arrival | passed (404) | 429-share (measured) | theory `(R−30)/R` |
|---|---|---|---|
| 30 r/s | 30 r/s | 0 % | 0 % |
| 60 r/s | 30 r/s | 49.9 % | 50 % |
| 120 r/s | 30 r/s | 75.0 % | 75 % |

Steady pass-rate pins to exactly 30 r/s, `burst≈50` absorbs the initial spike,
and p99 stays < 15 ms on **both** the pass and the 429 path even at 4× overload.

**Capacity & WAF overhead (rate disabled, `enforce`, over the path).** vegeta
sweep:

| target req/s | p50 | p99 |
|---|---|---|
| 800 | 2.7 ms | 16.8 ms |
| 2 000 | 3.4 ms | 91 ms |
| 4 000 | 13.9 ms | 1.57 s |
| 8 000 | 58 ms | 1.42 s |

The p99 tail past ~800 req/s is the generator path's, not the server's: server
CPU stayed below saturation through the sweep.

**CPU — `waf off` vs `enforce` at matched load** (rate disabled, mid-load
sample). `nginx` = summed worker CPU, 100 % = one core:

| req/s | nginx CPU (off → on) | WAF Δ (nginx) |
|---|---|---|
| 1 000 | 51 % → 58 % | +7 % |
| 2 000 | 104 % → 131 % | +27 % |
| 4 000 | 218 % → 252 % | +34 % |
| 6 000 | 272 % → 313 % | +41 % |
| 8 000 | 296 % → 406 % | **+110 %** (~1.1 core) |

The WAF's CPU cost is in the noise at low-mid load and only becomes material at
the top of the sweep: ~+1 core of work at 8k req/s. (The 3k row is omitted — separate runs
with 8 s samples put its per-point delta inside measurement noise.)

**True serving latency (loopback, path jitter removed).** Same sweep on the box
against `127.0.0.1` (vegeta co-located, so valid only ≤ ~2k req/s before the
generator steals cores):

| | p50 | p99 |
|---|---|---|
| `waf off`, 1 000 r/s | 0.71 ms | 9.8 ms |
| `enforce`, 1 000 r/s | 0.73 ms | 7.2 ms |
| `enforce`, 2 000 r/s | 0.67 ms | 25.0 ms |

**The full WAF pipeline (geo + JA4 + UA-parse + list-match + rate bookkeeping)
costs ~30 µs/request at the median** — lost in the ~0.7 ms TLS+nginx floor.

**Operating point — p99 ≤ 25 ms:** ~800 req/s over the path, ~2 000 req/s on
loopback. Both ceilings are set by the **measurement path** (network jitter /
co-located generator CPU), not by heavybag — p50/p95 stay ~3–5 ms well past them.

**Verdict: heavybag is effectively free.** The generator path, not heavybag, was
the bottleneck; the WAF itself adds ~30 µs/req of latency and a fraction of a
core until near saturation.

> Caveats: black-box over a bandwidth-limited path (the p99 tail is the path's,
> not the server's); loopback CPU above ~2–4k req/s is confounded by the
> co-located generator; numbers are machine- and path-specific, not a portable
> benchmark.
</details>

## Runtime behavior

The HTTP head's per-request decision chain (cheap → expensive; the **first**
deny finalizes the request):

```mermaid
flowchart TB
    START(["HTTP request"]) --> SUB{"main request?"}
    SUB -- "subreq / internal redirect" --> SKIP["DECLINED — never re-scanned"]
    SUB -- yes --> PRD["POST_READ: canonical client IP<br/>peer, or XFF from waf_trusted_proxy"]
    PRD --> MODE{"waf mode"}
    MODE -- off --> ALLOW(["DECLINED — request proceeds"])
    MODE -- "detect / enforce" --> REP{"1 · IP reputation<br/>allow ▸ block ▸ geo ▸ flag ▸ asn ▸ flag_cc ▸ country"}
    REP -- deny --> D1["403 / 404"]
    REP -- pass --> METH{"2 · method filter<br/>allow-list / deny-list"}
    METH -- deny --> D2["404"]
    METH -- pass --> RATE{"3 · rate limit<br/>per-IP token bucket (for_geo)"}
    RATE -- over --> D3["429"]
    RATE -- pass --> UA["4 · classify $waf_type<br/>+ $waf_ua_* / spoof if stats live"]
    UA --> BOT{"5 · bot_block<br/>scanner / empty UA?"}
    BOT -- hostile --> D4["404"]
    BOT -- pass --> FAKE{"6 · fake-bot<br/>crawler IP outside verified range?"}
    FAKE -- fake --> D5["403"]
    FAKE -- pass --> SCAN{"7 · scanner path regex"}
    SCAN -- hit --> D6["404 / 403 / 444"]
    SCAN -- pass --> SIG{"8 · args → cookie → referer<br/>signature buckets"}
    SIG -- hit --> D7["404 / 403 / 444"]
    SIG -- pass --> OK(["allowed — DECLINED<br/>$waf_reason = none / allowlist"])
```

> **Detect mode.** Every `deny` edge above is routed through the same
> detect-aware finalizer: under `waf detect` the block is **not** applied —
> instead `would_block[reason]` is bumped and the request continues down the
> chain (it is allowed). The response-path `Server`-token / error-page spoof
> runs on **every** response (allow or block), independent of this chain.

**HTTP head:**

- **`POST_READ` phase:** resolve the canonical client IP (peer, or XFF from
  a trusted proxy) and stash it for the reputation check.
- **`PREACCESS` phase** (cheap → expensive, see the diagram above): IP
  reputation → method filter (`waf_method_allow`/`waf_method_deny`) → per-IP
  rate limit → UA classification (`$waf_type`) → `waf_bot_block` gate →
  fake-bot verification → scanner path regex → args/cookie/referer signatures
  (in that order). The rate limit runs *before* UA classification because a
  hash + CAS is cheaper than the classification regexes. Classification always
  sets `$waf_type`; `waf_bot_block` only *acts* on `scanner`/`empty`. The first
  deny finalizes the request. `$waf_type` is also computed lazily by the
  variable get-handler, so it is correct even when referenced under `waf off`.
- **Header/body filters:** the `Server:` token is overridden to
  `waf_server_token` and built-in nginx error pages are rewritten to an
  Apache-style fingerprint. These filters install in `postconfiguration`
  and run **process-wide** (they will also stamp the `auth_http` response,
  which is harmless — `ngx_mail` ignores it).
- Subrequests and internal redirects are never re-scanned.

**Mail head:** the `auth_http` content handler runs `reputation_check` on the
`Client-IP` header that `ngx_mail` supplies — see
[Mail (SMTP) protection](#mail-smtp-protection).

**Stream head:** the stream `ACCESS` phase handler runs `reputation_check` on
the connection peer and closes the connection on any deny — see
[Stream (L4) protection](#stream-l4-protection).


## Threat model & rule tuning

The rule set is fitted to this edge's real attack surface, not guessed. A
~4-year pre-heavybag capture (1.65M requests) shows a pure internet-scan profile:
PHP/CMS probing dominates (`php` 364k, `wordpress` 139k), credential/secret
harvesting is a fast-growing second (`secret_vcs` 161k, led by `/.env` and
`/.git/config`), followed by router/IoT RCE and appliance-CVE probes — with
scan volume roughly **doubling year over year**. ~36% of all traffic already
404'd at the legacy backend, and ~8% was non-HTTP protocol junk (TLS/RDP/SMB/SSH
banners, malware beacons) rejected at nginx's request-line parser as 400 —
*before* any heavybag phase runs, so heavybag deliberately does not try to classify it.

`scanners.list` is maintained by a repeatable, read-only gap-analysis loop
against this corpus (libc tools only — no libloc). See
[`docs/threat-model.md`](docs/threat-model.md) for the full profile: per-class
volumes, source/UA intelligence, the protocol-junk analysis, and the A–D
tuning/test program (gap-analysis · detect-mode FP/TP replay · real-attack
regression fixtures · geo/ASN tuning).

**Corpus tooling.** The capture lives in `ngxlogs/access.log` (read-only, not
tracked). The replay and regression fixtures committed under
`modules/ngx_http_heavybag/tests/corpus/` (`replay-*.jsonl`,
`regression-*.jsonl`, `fixtures/*.jsonl`) are derived from that edge log. They
carry no client source addresses and are sanitized of the site's own domains,
but they do contain attacker-supplied payload strings verbatim, including
third-party IPs and hostnames embedded in exploit payloads. The per-IP feeds
and reports (honeypot D) are IP-bearing and stay gitignored. The committable,
core-perl tools are:

- **`tools/extract-replay-vectors.pl`** — single read-only pass over the
  capture → the deduplicated, §3-class-labelled `replay-vectors.jsonl` attack
  vector set (+ `replay-vectors.summary.txt` sanity gate). `--ua-vectors` /
  `--referer-vectors` additionally emit the raw User-Agent / Referer header
  feeds (the only request headers the combined log preserves).
- **`tools/build-header-fixtures.pl`** — assembles the per-dimension
  replay fixtures (UA / Referer / Cookie / fake-bot) by merging the corpus
  feeds with the external threat-intel below and synthetic SQLi, sanitizing the
  uncurated lists (drop control bytes / comments, decode HTML entities).
- **`tests/heavybag-replay-test.conf`** — the dimension-clean detect-mode vhosts the
  corpus is replayed against (exactly one matcher enabled per vhost, no
  `proxy_pass`, loopback-only, no `waf_trusted_proxy`).
- **`tests/replay-client.pl`** + **`tests/run-replay-tests.sh`** — the replay
  harness: a raw-socket HTTP client (always connects to `127.0.0.1`, never to a
  vector-derived target; per-header CRLF framing; no corpus byte ever reaches a
  shell) reads each request's verdict off the `X-WAF-Reason` response header
  (`waf_reason_header on`), and the harness produces an FP gate (legit baseline
  must stay zero-block), a per-class coverage meter, and a volume-ranked
  uncovered-hostile export that feeds the gap-analysis loop.
- **[`docs/threat-intel-sources.md`](docs/threat-intel-sources.md)** — source
  catalogue for the header-attack fixtures (the log has no Cookie/Host/XFF, so
  those come from maintained external threat-intel: OWASP CRS, SecLists,
  nginx-ultimate-bad-bot-blocker, monperrus/crawler-user-agents, FuzzDB).
- **[`docs/honeypot-B-plan.md`](docs/honeypot-B-plan.md)** — the detect-mode
  FP/TP replay design (work-stream B): FP gate + per-class coverage meter.

## Notes & limitations

- HTTP/3 client handshake is not exercised in the sandbox (the host curl
  has no QUIC backend); the QUIC listener comes up and HTTP/1.1 + HTTP/2
  are verified.
- Docker is not used in this environment; everything builds from source.
- `waf_mail_backend` does not validate that the MTA is reachable — it only
  validates that the address is a numeric IP and the port is in range.
- Any geo-dependent deny policy (`waf_geo_block`, `waf_geo_whitelist`,
  `waf_asn_block`, `waf_flag_block` — including a bare `waf_flag_block unknown`,
  which needs the database to know that a source is absent) **requires**
  `waf_geo_db`. Configuring one
  without a geo database is a **hard config error** — `nginx -t` fails and nginx
  refuses to start/reload — because a geo policy with no database would
  silently fail open (allow everyone) and the gap would never surface.
  (`waf_blocklist` / `waf_allowlist` are plain CIDR and need no geo database.)
- The stream (L4) head does pure IP reputation — no UA, scanner-path, or
  spoofing logic (L4 has no headers or request line).
- **Subrequests are not inspected.** Both handlers return early for
  `r != r->main`, so an nginx-internal subrequest (`ssi`, `mirror`,
  `auth_request`, `X-Accel-Redirect`, …) is never run through the WAF pipeline.
  This is deliberate and, in the normal case, harmless: heavybag inspects the
  **main** request at `POST_READ` and `PREACCESS`, which both run *before*
  `mirror` (`PRECONTENT`) and `auth_request` (`ACCESS`) — so by the time a
  subrequest exists, its content has already been inspected (and blocked, if it
  was hostile) on the main request, and `mirror` discards its response anyway.
  It also keeps one client request counted once. The consequence to be aware of:
  a *stricter* per-location heavybag ruleset on the subrequest's target
  `location` does **not** apply to the subrequest — only the main request's
  location ruleset was ever evaluated. If you rely on `mirror` or
  `auth_request` to reach a real client-facing backend that carries rules you
  assume are enforced, verify that assumption; this is an inherent limitation
  of nginx's subrequest architecture, not something the module can close from
  a phase handler.


## Reference

The `reference/` directory keeps the two source files the geo subsystem was
developed against — they are not compiled into the build, but document where
the embedded reader came from and how it is validated:

- **`reference/nanolibloc.c`** — the minimal, dependency-free libloc
  (`location.db`) reader by **arpi_esp**, from
  [`gereoffy/ipstat46`](https://github.com/gereoffy/ipstat46/blob/main/nanolibloc.c).
  The module's `heavybag_geo.c` is an in-tree adaptation of it (mmap'd, read-only,
  libc-only). Credit and thanks to arpi_esp for the original nanolibloc.
- **`reference/loctest.c`** — a standalone geo oracle: it resolves IPs against
  `location.db` independently of nginx, used to cross-check the module's
  country / network-flag lookups during development.
- **`reference/locverify.c`** — a standalone signature oracle: it reproduces
  libloc's ECDSA P-521 / SHA-512 database verification independently of nginx,
  used to cross-check `heavybag_geo.c`'s load-time signature check.
- **`reference/geolookup.c`** — a standalone IP → CC/ASN/flags resolver (the
  *fixed* radix-trie walk ported from `heavybag_geo.c`), printing one TSV line
  per IP from stdin. Built for the honeypot work-stream D offline ASN/geo
  tuning; signature verification is deliberately skipped (offline analysis of
  an already-trusted local DB), so it stays libc-only (no `-lcrypto`).

The seed UA signature lists in `modules/ngx_http_heavybag/lists/` were distilled
from these public catalogues (all permissively licensed); refresh against them
periodically — AI-crawler UAs in particular drift fast:

- **Matomo Device Detector** — [`bots.yml`](https://github.com/matomo-org/device-detector/blob/master/regexes/bots.yml)
- **monperrus/crawler-user-agents** — [`crawler-user-agents.json`](https://github.com/monperrus/crawler-user-agents)
- **ai.robots.txt** — [AI crawler list](https://github.com/ai-robots-txt/ai.robots.txt)
- **CrawlerDetect** — [`Crawlers.php`](https://github.com/JayBizzle/Crawler-Detect)
- libloc / IPFire location DB — [location.ipfire.org](https://location.ipfire.org/)
