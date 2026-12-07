/*
 * ngx_http_heavybag_module - waf_status content handler + serializers
 *
 * Installed by the `waf_status;` directive on a location. Restricts to
 * GET/HEAD, snapshots the lock-free shm counter struct once, parses the
 * last URI path segment to pick a format (/waf/stat/{prometheus,json,plain},
 * default plain) and renders the counter model. Runs in the CONTENT phase,
 * so the ACCESS phase (allow/deny) is enforced before any counter is shown.
 *
 * SECURITY -- what is and is NOT safe to emit, per source:
 *   - geo-DB country codes are SANITIZED to [A-Z0-9] (ngx_http_heavybag_cc_chars,
 *     any other byte -> '?') before output, in EVERY format -- a hostile DB
 *     byte can never reach the wire.
 *   - server_name is operator config, not attacker-influenceable. The
 *     machine-readable formats still escape it at the boundary (JSON per
 *     RFC 8259 via ngx_escape_json; Prometheus label values via
 *     ngx_http_heavybag_prom_escape) so a regex/quoted name cannot break the
 *     document. The PLAIN format is a human/debug view and prints the name
 *     verbatim -- it is not a parser target.
 *   - reason / type / category labels are compile-time ASCII constants
 *     (ngx_http_heavybag_reason_str[] etc.), so they need no escaping.
 *   - The geo health block exposes only the network count and mapped size,
 *     never the database path or build host. No client IP / PII is ever emitted.
 */

#include "heavybag_status.h"

#ifndef HEAVYBAG_STAT_CC_UNIT_TEST
#include "ngx_http_heavybag.h"
#include "heavybag_geo.h"
#include "heavybag_rate.h"
#include "heavybag_ua_parse.h"
#else
/*
 * Unit-test runtime shim (-DHEAVYBAG_STAT_CC_UNIT_TEST): the cc-table core uses
 * only these two atomic ops. Single-threaded test, but real __sync builtins so
 * the cmp_set/fetch_add semantics match production rather than a hand-rolled
 * fake. Everything below the cc core is nginx-coupled and is compiled out.
 */
#define ngx_atomic_cmp_set(lock, old, set)  __sync_bool_compare_and_swap(lock, old, set)
#define ngx_atomic_fetch_add(value, add)    __sync_fetch_and_add(value, add)
#endif


/*
 * Lock-free per-country counter bump (open-addressed, linear probe). cc16==0
 * is the empty-slot sentinel (no real ISO-2 code packs to 0), claimed once
 * with ngx_atomic_cmp_set; a lost race re-reads the winner and reuses the
 * slot if it matches. A full table bumps cc_overflow and drops the sample
 * rather than corrupt a slot. Shared by both heads (the STREAM head enters
 * here through the opaque pointer, never seeing the layout struct). NULL
 * zone is a no-op. Lives in the status TU (it owns the cc[] layout) and is
 * isolated for the test by HEAVYBAG_STAT_CC_UNIT_TEST; the rest of this file is
 * the nginx-coupled serializers + content handler, compiled out under the test.
 */
void
ngx_http_heavybag_stat_cc_bump(void *shm, uint16_t cc16, ngx_uint_t blocked)
{
    ngx_uint_t                probe, slot;
    ngx_atomic_uint_t         cur;
    ngx_http_heavybag_stat_cc_t   *cc;
    ngx_http_heavybag_stat_shm_t  *sh = shm;

    if (sh == NULL || cc16 == 0) {
        return;
    }

    slot = (ngx_uint_t) cc16 % HEAVYBAG_STAT_CC_SLOTS;

    for (probe = 0; probe < HEAVYBAG_STAT_CC_SLOTS; probe++) {
        cc = &sh->cc[(slot + probe) % HEAVYBAG_STAT_CC_SLOTS];

        cur = cc->cc16;
        if (cur == 0) {
            if (ngx_atomic_cmp_set(&cc->cc16, 0, cc16)) {
                cur = cc16;             /* we claimed this empty slot */
            } else {
                cur = cc->cc16;         /* LCOV_EXCL_LINE: lost the claim CAS, re-read winner; lock-free CAS-lose, single-threaded never reaches it (no TSan stress for the cc table) */
            }
        }

        if (cur == cc16) {
            (void) ngx_atomic_fetch_add(&cc->total, 1);
            if (blocked) {
                (void) ngx_atomic_fetch_add(&cc->blocked, 1);
            }
            return;
        }
        /* slot owned by another country: probe the next one */
    }

    (void) ngx_atomic_fetch_add(&sh->cc_overflow, 1);
}


/*
 * Field-wise snapshot of the fixed counter section into caller storage.
 *
 * Deliberately NOT the bulk `*dst = *sh` struct assignment it replaces: that
 * lowers to a multi-KB memcpy whose word/vector stores are free to split a
 * counter that a worker is bumping right then, so a single rendered number
 * could be neither the pre- nor the post-bump value (a torn read). Copying
 * each counter on its own keeps every load word-sized and naturally aligned,
 * which is a single indivisible load on every platform nginx supports -- so
 * each number emitted is a value that counter genuinely held.
 *
 * PER-COUNTER atomicity: yes. CROSS-COUNTER consistency: NO. The counters are
 * read one after another with no lock, so a total and its breakdown may come
 * from slightly different instants (http_requests_total can already include a
 * request whose http_blocked[] bump has not landed yet). That is the intended
 * trade for a lock-free hot path, it is what the bulk copy actually delivered
 * too, and it is acceptable for monitoring -- consumers must treat the numbers
 * as a sample, not as a transaction.
 *
 * Lives above the HEAVYBAG_STAT_CC_UNIT_TEST guard with the cc core (it needs
 * only the layout struct, no nginx runtime) so the standalone unit test can
 * assert that every field is actually copied.
 */
static void
ngx_http_heavybag_stat_snapshot(ngx_http_heavybag_stat_shm_t *dst,
    ngx_http_heavybag_stat_shm_t *sh)
{
    ngx_uint_t  i;

    /* plain (non-atomic) header fields: written once at init / reload */
    dst->layout = sh->layout;
    dst->start_time = sh->start_time;
    dst->last_reload_time = sh->last_reload_time;
    dst->nvhosts = sh->nvhosts;

    dst->http_requests_total = sh->http_requests_total;
    dst->http_allowed = sh->http_allowed;
    dst->http_allowlist_hits = sh->http_allowlist_hits;
    dst->http_verified_bot_geo_bypass = sh->http_verified_bot_geo_bypass;
    dst->http_rdns_lookups = sh->http_rdns_lookups;
    dst->http_rdns_cache_hits = sh->http_rdns_cache_hits;
    dst->http_rdns_verified = sh->http_rdns_verified;
    dst->http_rdns_failed = sh->http_rdns_failed;

    for (i = 0; i < HEAVYBAG_REASON_MAX; i++) {
        dst->http_blocked[i] = sh->http_blocked[i];
        dst->http_would_block[i] = sh->http_would_block[i];
        dst->stream_denied[i] = sh->stream_denied[i];
        dst->stream_would_block[i] = sh->stream_would_block[i];
    }

    for (i = 0; i < HEAVYBAG_ACTION_MAX; i++) {
        dst->http_scanner_path[i] = sh->http_scanner_path[i];
    }

    dst->http_resp_403 = sh->http_resp_403;
    dst->http_resp_404 = sh->http_resp_404;
    dst->http_resp_444 = sh->http_resp_444;
    dst->http_resp_429 = sh->http_resp_429;

    for (i = 0; i < HEAVYBAG_UA_MAX; i++) {
        dst->http_ua[i] = sh->http_ua[i];
    }

    for (i = 0; i < HEAVYBAG_CAT_MAX; i++) {
        dst->http_ua_cat[i] = sh->http_ua_cat[i];
    }

    dst->http_ua_spoofed = sh->http_ua_spoofed;

    for (i = 0; i < HEAVYBAG_FLAG_SLOTS; i++) {
        dst->flag_blocked[i] = sh->flag_blocked[i];
    }

    dst->stream_connections_total = sh->stream_connections_total;
    dst->stream_allowed = sh->stream_allowed;

    dst->cc_overflow = sh->cc_overflow;

    for (i = 0; i < HEAVYBAG_STAT_CC_SLOTS; i++) {
        dst->cc[i].cc16 = sh->cc[i].cc16;
        dst->cc[i].total = sh->cc[i].total;
        dst->cc[i].blocked = sh->cc[i].blocked;
    }
}


/*
 * Number of per-vhost rows a /status render may safely walk. THREE bounds all
 * have to hold and the smallest wins:
 *
 *   conf_nvhosts - what this cycle's configuration counted;
 *   nservers     - length of cmcf->servers, the array the server_name pointers
 *                  are read from;
 *   shm_nvhosts  - the segment's OWN nvhosts, i.e. the length of the trailing
 *                  per-vhost array it was allocated with (the bounds-check
 *                  contract on ngx_http_heavybag_stat_vhost(), status.h).
 *
 * The third bound is not redundant with the first: on a reload nginx re-attaches
 * the EXISTING segment, so a cycle that adds server{} blocks sees a larger
 * conf_nvhosts than the slab was sized for, and walking conf_nvhosts rows reads
 * past the end of the per-vhost array. Reconciling the segment on reload is the
 * root fix; this clamp is the render-side belt that holds either way.
 *
 * Pure integer math, kept above the HEAVYBAG_STAT_CC_UNIT_TEST guard so it is
 * unit-testable without the nginx runtime.
 */
static ngx_uint_t
ngx_http_heavybag_status_nvhosts(ngx_uint_t conf_nvhosts, ngx_uint_t nservers,
    ngx_uint_t shm_nvhosts)
{
    ngx_uint_t  n = conf_nvhosts;

    if (n > nservers) {
        n = nservers;
    }

    if (n > shm_nvhosts) {
        n = shm_nvhosts;
    }

    return n;
}


#ifndef HEAVYBAG_STAT_CC_UNIT_TEST

#define HEAVYBAG_STAT_FMT_PLAIN       0
#define HEAVYBAG_STAT_FMT_JSON        1
#define HEAVYBAG_STAT_FMT_PROMETHEUS  2

/* generous per-metric-line upper bound (token + number + punctuation) */
#define HEAVYBAG_STAT_LINE            256


static ngx_str_t  heavybag_stat_ct_text = ngx_string("text/plain");
static ngx_str_t  heavybag_stat_ct_json = ngx_string("application/json");

/* flag_blocked[] slot labels, parallel to heavybag_flag_bits[] in the module TU */
static const char *heavybag_flag_label[HEAVYBAG_FLAG_SLOTS] = {
    "anon", "satellite", "anycast", "drop"
};


/* Pick the format from the last '/'-delimited URI segment; default plain. */
static ngx_uint_t
ngx_http_heavybag_status_format(ngx_str_t *uri)
{
    u_char  *p;
    size_t   len;

    p = uri->data + uri->len;
    while (p > uri->data && *(p - 1) != '/') {
        p--;
    }
    len = (size_t) (uri->data + uri->len - p);

    if (len == sizeof("prometheus") - 1
        && ngx_strncmp(p, "prometheus", len) == 0)
    {
        return HEAVYBAG_STAT_FMT_PROMETHEUS;
    }

    if (len == sizeof("json") - 1 && ngx_strncmp(p, "json", len) == 0) {
        return HEAVYBAG_STAT_FMT_JSON;
    }

    return HEAVYBAG_STAT_FMT_PLAIN;
}


/*
 * Append s[0..len) to *p (bounded by last), escaping Prometheus label-value
 * specials: backslash, double-quote and newline. Any other control byte
 * (< 0x20) has no text-exposition escape, so it is DROPPED - a hostile or
 * odd server_name cannot break the label or the scrape line. Printable bytes
 * are emitted verbatim; the caller owns the surrounding quotes.
 */
static u_char *
ngx_http_heavybag_prom_escape(u_char *p, u_char *last, u_char *s, size_t len)
{
    size_t  i;
    u_char  c;

    for (i = 0; i < len; i++) {
        c = s[i];

        if (c == '\\' || c == '"' || c == '\n') {
            if (last - p < 2) {
                break;
            }
            *p++ = '\\';
            *p++ = (c == '\n') ? 'n' : c;

        } else if (c < 0x20) {
            /* no text-format escape for other control bytes - drop it */
            continue;

        } else {
            if (p >= last) {
                break;
            }
            *p++ = c;
        }
    }

    return p;
}


/* Render a packed cc16 into two sanitized bytes for the human (plain) format:
 * keep [A-Z0-9], collapse anything else (hostile DB byte) to '?'. */
static void
ngx_http_heavybag_cc_chars(uint16_t cc16, u_char out[2])
{
    u_char  c0 = (u_char) (cc16 >> 8);
    u_char  c1 = (u_char) (cc16 & 0xff);

    out[0] = ((c0 >= 'A' && c0 <= 'Z') || (c0 >= '0' && c0 <= '9')) ? c0 : '?';
    out[1] = ((c1 >= 'A' && c1 <= 'Z') || (c1 >= '0' && c1 <= '9')) ? c1 : '?';
}


/*
 * Fixed (non per-country, non per-vhost) metric-line headroom: health plus all
 * global / reason / would_block / ua / ua_cat / spoofed / flag / scanner / resp
 * lines. A 128-line base covers the format-invariant scalar lines with ample
 * headroom; the enum-indexed counter arrays are added on top so adding a
 * reason / UA / category / action / flag value grows the bound automatically
 * instead of silently overflowing the rendered buffer.
 */
#define HEAVYBAG_STAT_FIXED_LINES                                             \
    (128                       /* format-invariant scalar / health lines */  \
     + 4 * HEAVYBAG_REASON_MAX /* http+stream blocked + would_block       */  \
     + HEAVYBAG_UA_MAX         /* http_ua                                 */  \
     + HEAVYBAG_CAT_MAX        /* http_ua_cat                             */  \
     + HEAVYBAG_ACTION_MAX     /* http_scanner_path                       */  \
     + HEAVYBAG_FLAG_SLOTS)    /* flag_blocked                            */

/*
 * Compute a true upper bound on the rendered body size. Each metric line is
 * capped at HEAVYBAG_STAT_LINE; per-vhost lines additionally carry the server
 * name, whose escaped form can expand up to 6x (JSON \u00XX worst case), so
 * 6*name.len is budgeted per occurrence. All multiplications are guarded
 * against size_t overflow (returns 0 on overflow, which the caller rejects).
 */
static size_t
ngx_http_heavybag_status_bufsize(ngx_uint_t nvhosts,
    ngx_http_core_srv_conf_t **cscfp)
{
    size_t      size, per_vhost_fixed, name_part;
    ngx_uint_t  i;

    /* fixed section: health + all global/reason/would_block/ua/flag/scanner/
     * resp lines (two extra HEAVYBAG_REASON_MAX loops for would_block headroom) */
    size = HEAVYBAG_STAT_FIXED_LINES * HEAVYBAG_STAT_LINE;

    /* per-country: up to two metric lines per slot */
    if (HEAVYBAG_STAT_CC_SLOTS > (NGX_MAX_SIZE_T_VALUE / (2 * HEAVYBAG_STAT_LINE))) {
        return 0;
    }
    size += (size_t) HEAVYBAG_STAT_CC_SLOTS * 2 * HEAVYBAG_STAT_LINE;

    /* per-vhost: (HEAVYBAG_REASON_MAX + 2) lines, each HEAVYBAG_STAT_LINE + name */
    per_vhost_fixed = (size_t) (HEAVYBAG_REASON_MAX + 2) * HEAVYBAG_STAT_LINE;

    for (i = 0; i < nvhosts; i++) {
        name_part = (size_t) (HEAVYBAG_REASON_MAX + 2) * 6 * cscfp[i]->server_name.len;

        if (name_part > NGX_MAX_SIZE_T_VALUE - per_vhost_fixed) {
            return 0;
        }
        name_part += per_vhost_fixed;

        if (name_part > NGX_MAX_SIZE_T_VALUE - size) {
            return 0;
        }
        size += name_part;
    }

    return size;
}


/* --- plain (stub_status-style) ------------------------------------------- */

/*
 * Render the counter snapshot as a stub_status-style plain-text dump into
 * the buffer [p, last): global totals followed by one line group per vhost
 * and per-country/flag breakdown. Returns the advanced write pointer.
 */
static u_char *
ngx_http_heavybag_status_plain(u_char *p, u_char *last,
    ngx_http_heavybag_stat_shm_t *snap, ngx_http_heavybag_stat_shm_t *sh,
    ngx_uint_t nvhosts, ngx_http_core_srv_conf_t **cscfp,
    ngx_http_heavybag_geo_db_t *geo_db, ngx_atomic_uint_t rate_overflow)
{
    u_char                      cc[2];
    time_t                      now;
    ngx_uint_t                  i, idx;
    ngx_http_heavybag_stat_vhost_t  *v;

    now = ngx_time();

    p = ngx_snprintf(p, last - p,
                     "heavybag_up 1\n"
                     "uptime_seconds %T\n"
                     "last_reload %T\n",
                     now - snap->start_time, snap->last_reload_time);

    if (geo_db != NULL) {
        p = ngx_snprintf(p, last - p,
                         "geo_configured 1\n"
                         "geo_networks %uz\n"
                         "geo_db_size_bytes %uz\n",
                         (size_t) (geo_db->block_len[NGX_HTTP_HEAVYBAG_GEO_ND] / 12),
                         geo_db->map_size);
    } else {
        p = ngx_snprintf(p, last - p, "geo_configured 0\n");
    }

    p = ngx_snprintf(p, last - p,
                     "http_requests_total %uA\n"
                     "http_allowed %uA\n"
                     "http_allowlist_hits %uA\n"
                     "http_verified_bot_geo_bypass %uA\n"
                     "http_rdns_lookups %uA\n"
                     "http_rdns_cache_hits %uA\n"
                     "http_rdns_verified %uA\n"
                     "http_rdns_failed %uA\n",
                     (ngx_atomic_uint_t) snap->http_requests_total,
                     (ngx_atomic_uint_t) snap->http_allowed,
                     (ngx_atomic_uint_t) snap->http_allowlist_hits,
                     (ngx_atomic_uint_t) snap->http_verified_bot_geo_bypass,
                     (ngx_atomic_uint_t) snap->http_rdns_lookups,
                     (ngx_atomic_uint_t) snap->http_rdns_cache_hits,
                     (ngx_atomic_uint_t) snap->http_rdns_verified,
                     (ngx_atomic_uint_t) snap->http_rdns_failed);

    for (i = HEAVYBAG_REASON_NONE + 1; i < HEAVYBAG_REASON_MAX; i++) {
        p = ngx_snprintf(p, last - p, "http_blocked_%V %uA\n",
                         &ngx_http_heavybag_reason_str[i],
                         (ngx_atomic_uint_t) snap->http_blocked[i]);
    }

    for (i = HEAVYBAG_REASON_NONE + 1; i < HEAVYBAG_REASON_MAX; i++) {
        p = ngx_snprintf(p, last - p, "http_would_block_%V %uA\n",
                         &ngx_http_heavybag_reason_str[i],
                         (ngx_atomic_uint_t) snap->http_would_block[i]);
    }

    p = ngx_snprintf(p, last - p,
                     "http_resp_403 %uA\n"
                     "http_resp_404 %uA\n"
                     "http_resp_444 %uA\n"
                     "http_resp_429 %uA\n"
                     "http_scanner_path_404 %uA\n"
                     "http_scanner_path_403 %uA\n"
                     "http_scanner_path_444 %uA\n",
                     (ngx_atomic_uint_t) snap->http_resp_403,
                     (ngx_atomic_uint_t) snap->http_resp_404,
                     (ngx_atomic_uint_t) snap->http_resp_444,
                     (ngx_atomic_uint_t) snap->http_resp_429,
                     (ngx_atomic_uint_t) snap->http_scanner_path[HEAVYBAG_ACTION_404],
                     (ngx_atomic_uint_t) snap->http_scanner_path[HEAVYBAG_ACTION_403],
                     (ngx_atomic_uint_t) snap->http_scanner_path[HEAVYBAG_ACTION_444]);

    for (i = 0; i < HEAVYBAG_UA_MAX; i++) {
        p = ngx_snprintf(p, last - p, "http_ua_%V %uA\n",
                         &ngx_http_heavybag_type_str[i],
                         (ngx_atomic_uint_t) snap->http_ua[i]);
    }

    for (i = 0; i < HEAVYBAG_CAT_MAX; i++) {
        p = ngx_snprintf(p, last - p, "http_ua_cat_%V %uA\n",
                         ngx_http_heavybag_category_str((ngx_http_heavybag_ua_category_e) i),
                         (ngx_atomic_uint_t) snap->http_ua_cat[i]);
    }

    p = ngx_snprintf(p, last - p, "http_ua_spoofed %uA\n",
                     (ngx_atomic_uint_t) snap->http_ua_spoofed);

    for (i = 0; i < HEAVYBAG_FLAG_SLOTS; i++) {
        p = ngx_snprintf(p, last - p, "http_flag_%s %uA\n",
                         heavybag_flag_label[i],
                         (ngx_atomic_uint_t) snap->flag_blocked[i]);
    }

    p = ngx_snprintf(p, last - p,
                     "stream_connections_total %uA\n"
                     "stream_allowed %uA\n",
                     (ngx_atomic_uint_t) snap->stream_connections_total,
                     (ngx_atomic_uint_t) snap->stream_allowed);

    for (i = HEAVYBAG_REASON_NONE + 1; i < HEAVYBAG_REASON_MAX; i++) {
        p = ngx_snprintf(p, last - p, "stream_denied_%V %uA\n",
                         &ngx_http_heavybag_reason_str[i],
                         (ngx_atomic_uint_t) snap->stream_denied[i]);
    }

    for (i = HEAVYBAG_REASON_NONE + 1; i < HEAVYBAG_REASON_MAX; i++) {
        p = ngx_snprintf(p, last - p, "stream_would_block_%V %uA\n",
                         &ngx_http_heavybag_reason_str[i],
                         (ngx_atomic_uint_t) snap->stream_would_block[i]);
    }

    p = ngx_snprintf(p, last - p,
                     "cc_overflow %uA\n"
                     "rate_overflow %uA\n",
                     (ngx_atomic_uint_t) snap->cc_overflow,
                     rate_overflow);

    for (i = 0; i < HEAVYBAG_STAT_CC_SLOTS; i++) {
        if (snap->cc[i].cc16 == 0) {
            continue;
        }
        ngx_http_heavybag_cc_chars((uint16_t) snap->cc[i].cc16, cc);
        p = ngx_snprintf(p, last - p, "country %c%c total=%uA blocked=%uA\n",
                         cc[0], cc[1],
                         (ngx_atomic_uint_t) snap->cc[i].total,
                         (ngx_atomic_uint_t) snap->cc[i].blocked);
    }

    for (idx = 0; idx < nvhosts; idx++) {
        v = ngx_http_heavybag_stat_vhost(sh, idx);
        p = ngx_snprintf(p, last - p, "vhost \"%V\" requests=%uA allowed=%uA",
                         &cscfp[idx]->server_name,
                         (ngx_atomic_uint_t) v->requests,
                         (ngx_atomic_uint_t) v->allowed);
        for (i = HEAVYBAG_REASON_NONE + 1; i < HEAVYBAG_REASON_MAX; i++) {
            p = ngx_snprintf(p, last - p, " blocked_%V=%uA",
                             &ngx_http_heavybag_reason_str[i],
                             (ngx_atomic_uint_t) v->blocked[i]);
        }
        p = ngx_snprintf(p, last - p, "\n");
    }

#if (NGX_STAT_STUB)
    {
        extern ngx_atomic_t  *ngx_stat_active;
        extern ngx_atomic_t  *ngx_stat_reading;
        extern ngx_atomic_t  *ngx_stat_writing;
        extern ngx_atomic_t  *ngx_stat_waiting;
        extern ngx_atomic_t  *ngx_stat_accepted;
        extern ngx_atomic_t  *ngx_stat_handled;
        extern ngx_atomic_t  *ngx_stat_requests;

        p = ngx_snprintf(p, last - p,
                         "stub_active %uA\n"
                         "stub_reading %uA\n"
                         "stub_writing %uA\n"
                         "stub_waiting %uA\n"
                         "stub_accepted %uA\n"
                         "stub_handled %uA\n"
                         "stub_requests %uA\n",
                         (ngx_atomic_uint_t) *ngx_stat_active,
                         (ngx_atomic_uint_t) *ngx_stat_reading,
                         (ngx_atomic_uint_t) *ngx_stat_writing,
                         (ngx_atomic_uint_t) *ngx_stat_waiting,
                         (ngx_atomic_uint_t) *ngx_stat_accepted,
                         (ngx_atomic_uint_t) *ngx_stat_handled,
                         (ngx_atomic_uint_t) *ngx_stat_requests);
    }
#else
    p = ngx_snprintf(p, last - p, "# stub_status not available\n");
#endif

    return p;
}


/* --- json (RFC 8259) ----------------------------------------------------- */

/*
 * Render the counter snapshot as an RFC 8259 JSON object into the buffer
 * [p, last): global totals plus a per-vhost array with country and flag
 * sub-objects. Returns the advanced write pointer.
 */
static u_char *
ngx_http_heavybag_status_json(u_char *p, u_char *last,
    ngx_http_heavybag_stat_shm_t *snap, ngx_http_heavybag_stat_shm_t *sh,
    ngx_uint_t nvhosts, ngx_http_core_srv_conf_t **cscfp,
    ngx_http_heavybag_geo_db_t *geo_db, ngx_atomic_uint_t rate_overflow)
{
    u_char                      cc[2];
    size_t                      need;
    time_t                      now;
    ngx_str_t                  *name;
    ngx_uint_t                  i, idx, first;
    ngx_http_heavybag_stat_vhost_t  *v;

    now = ngx_time();

    p = ngx_snprintf(p, last - p,
                     "{\"heavybag_up\":1,\"uptime_seconds\":%T,\"last_reload\":%T,",
                     now - snap->start_time, snap->last_reload_time);

    if (geo_db != NULL) {
        p = ngx_snprintf(p, last - p,
            "\"geo\":{\"configured\":true,\"networks\":%uz,\"db_size_bytes\":%uz},",
            (size_t) (geo_db->block_len[NGX_HTTP_HEAVYBAG_GEO_ND] / 12),
            geo_db->map_size);
    } else {
        p = ngx_snprintf(p, last - p, "\"geo\":{\"configured\":false},");
    }

    p = ngx_snprintf(p, last - p,
                     "\"http\":{\"requests_total\":%uA,\"allowed\":%uA,"
                     "\"allowlist_hits\":%uA,"
                     "\"verified_bot_geo_bypass\":%uA,"
                     "\"rdns_lookups\":%uA,\"rdns_cache_hits\":%uA,"
                     "\"rdns_verified\":%uA,\"rdns_failed\":%uA,\"blocked\":{",
                     (ngx_atomic_uint_t) snap->http_requests_total,
                     (ngx_atomic_uint_t) snap->http_allowed,
                     (ngx_atomic_uint_t) snap->http_allowlist_hits,
                     (ngx_atomic_uint_t) snap->http_verified_bot_geo_bypass,
                     (ngx_atomic_uint_t) snap->http_rdns_lookups,
                     (ngx_atomic_uint_t) snap->http_rdns_cache_hits,
                     (ngx_atomic_uint_t) snap->http_rdns_verified,
                     (ngx_atomic_uint_t) snap->http_rdns_failed);

    for (i = HEAVYBAG_REASON_NONE + 1, first = 1; i < HEAVYBAG_REASON_MAX; i++) {
        p = ngx_snprintf(p, last - p, "%s\"%V\":%uA", first ? "" : ",",
                         &ngx_http_heavybag_reason_str[i],
                         (ngx_atomic_uint_t) snap->http_blocked[i]);
        first = 0;
    }

    p = ngx_snprintf(p, last - p, "},\"would_block\":{");

    for (i = HEAVYBAG_REASON_NONE + 1, first = 1; i < HEAVYBAG_REASON_MAX; i++) {
        p = ngx_snprintf(p, last - p, "%s\"%V\":%uA", first ? "" : ",",
                         &ngx_http_heavybag_reason_str[i],
                         (ngx_atomic_uint_t) snap->http_would_block[i]);
        first = 0;
    }

    p = ngx_snprintf(p, last - p,
                     "},\"responses\":{\"403\":%uA,\"404\":%uA,\"444\":%uA,"
                     "\"429\":%uA},"
                     "\"scanner_path\":{\"404\":%uA,\"403\":%uA,\"444\":%uA},"
                     "\"ua\":{",
                     (ngx_atomic_uint_t) snap->http_resp_403,
                     (ngx_atomic_uint_t) snap->http_resp_404,
                     (ngx_atomic_uint_t) snap->http_resp_444,
                     (ngx_atomic_uint_t) snap->http_resp_429,
                     (ngx_atomic_uint_t) snap->http_scanner_path[HEAVYBAG_ACTION_404],
                     (ngx_atomic_uint_t) snap->http_scanner_path[HEAVYBAG_ACTION_403],
                     (ngx_atomic_uint_t) snap->http_scanner_path[HEAVYBAG_ACTION_444]);

    for (i = 0, first = 1; i < HEAVYBAG_UA_MAX; i++) {
        p = ngx_snprintf(p, last - p, "%s\"%V\":%uA", first ? "" : ",",
                         &ngx_http_heavybag_type_str[i],
                         (ngx_atomic_uint_t) snap->http_ua[i]);
        first = 0;
    }

    p = ngx_snprintf(p, last - p, "},\"ua_cat\":{");
    for (i = 0, first = 1; i < HEAVYBAG_CAT_MAX; i++) {
        p = ngx_snprintf(p, last - p, "%s\"%V\":%uA", first ? "" : ",",
                         ngx_http_heavybag_category_str((ngx_http_heavybag_ua_category_e) i),
                         (ngx_atomic_uint_t) snap->http_ua_cat[i]);
        first = 0;
    }

    p = ngx_snprintf(p, last - p, "},\"spoofed\":%uA,\"flags\":{",
                     (ngx_atomic_uint_t) snap->http_ua_spoofed);
    for (i = 0; i < HEAVYBAG_FLAG_SLOTS; i++) {
        p = ngx_snprintf(p, last - p, "%s\"%s\":%uA", i ? "," : "",
                         heavybag_flag_label[i],
                         (ngx_atomic_uint_t) snap->flag_blocked[i]);
    }

    p = ngx_snprintf(p, last - p,
                     "}},\"stream\":{\"connections_total\":%uA,"
                     "\"allowed\":%uA,\"denied\":{",
                     (ngx_atomic_uint_t) snap->stream_connections_total,
                     (ngx_atomic_uint_t) snap->stream_allowed);

    for (i = HEAVYBAG_REASON_NONE + 1, first = 1; i < HEAVYBAG_REASON_MAX; i++) {
        p = ngx_snprintf(p, last - p, "%s\"%V\":%uA", first ? "" : ",",
                         &ngx_http_heavybag_reason_str[i],
                         (ngx_atomic_uint_t) snap->stream_denied[i]);
        first = 0;
    }

    p = ngx_snprintf(p, last - p, "},\"would_block\":{");

    for (i = HEAVYBAG_REASON_NONE + 1, first = 1; i < HEAVYBAG_REASON_MAX; i++) {
        p = ngx_snprintf(p, last - p, "%s\"%V\":%uA", first ? "" : ",",
                         &ngx_http_heavybag_reason_str[i],
                         (ngx_atomic_uint_t) snap->stream_would_block[i]);
        first = 0;
    }

    p = ngx_snprintf(p, last - p,
                     "}},\"cc_overflow\":%uA,\"rate_overflow\":%uA,"
                     "\"countries\":[",
                     (ngx_atomic_uint_t) snap->cc_overflow, rate_overflow);

    for (i = 0, first = 1; i < HEAVYBAG_STAT_CC_SLOTS; i++) {
        if (snap->cc[i].cc16 == 0) {
            continue;
        }
        ngx_http_heavybag_cc_chars((uint16_t) snap->cc[i].cc16, cc);
        p = ngx_snprintf(p, last - p,
                         "%s{\"cc\":\"%c%c\",\"total\":%uA,\"blocked\":%uA}",
                         first ? "" : ",", cc[0], cc[1],
                         (ngx_atomic_uint_t) snap->cc[i].total,
                         (ngx_atomic_uint_t) snap->cc[i].blocked);
        first = 0;
    }

    p = ngx_snprintf(p, last - p, "],\"vhosts\":[");

    for (idx = 0; idx < nvhosts; idx++) {
        v = ngx_http_heavybag_stat_vhost(sh, idx);
        name = &cscfp[idx]->server_name;

        p = ngx_snprintf(p, last - p, "%s{\"server\":\"", idx ? "," : "");
        /* ngx_escape_json(NULL,...) returns the EXTRA bytes escaping adds, not
         * the total -- the write consumes name->len + need. (bufsize already
         * over-allocates 6*name.len per vhost, so this guard never trips; it is
         * a correct belt on top of that proven bound, not the bound itself.) */
        need = ngx_escape_json(NULL, name->data, name->len);
        if ((size_t) (last - p) >= name->len + need) {
            p = (u_char *) ngx_escape_json(p, name->data, name->len);
        }
        p = ngx_snprintf(p, last - p,
                         "\",\"requests\":%uA,\"allowed\":%uA,\"blocked\":{",
                         (ngx_atomic_uint_t) v->requests,
                         (ngx_atomic_uint_t) v->allowed);
        for (i = HEAVYBAG_REASON_NONE + 1, first = 1; i < HEAVYBAG_REASON_MAX; i++) {
            p = ngx_snprintf(p, last - p, "%s\"%V\":%uA", first ? "" : ",",
                             &ngx_http_heavybag_reason_str[i],
                             (ngx_atomic_uint_t) v->blocked[i]);
            first = 0;
        }
        p = ngx_snprintf(p, last - p, "}}");
    }

    p = ngx_snprintf(p, last - p, "]}\n");

    return p;
}


/* --- prometheus (text exposition) ---------------------------------------- */

/*
 * Render the counter snapshot in the Prometheus text-exposition format into
 * the buffer [p, last): HELP/TYPE headers and metric lines labelled by
 * vhost, country and flag. Returns the advanced write pointer.
 */
static u_char *
ngx_http_heavybag_status_prometheus(u_char *p, u_char *last,
    ngx_http_heavybag_stat_shm_t *snap, ngx_http_heavybag_stat_shm_t *sh,
    ngx_uint_t nvhosts, ngx_http_core_srv_conf_t **cscfp,
    ngx_http_heavybag_geo_db_t *geo_db, ngx_atomic_uint_t rate_overflow)
{
    u_char                      cc[2];
    time_t                      now;
    ngx_str_t                  *name;
    ngx_uint_t                  i, idx;
    ngx_http_heavybag_stat_vhost_t  *v;

    now = ngx_time();

    p = ngx_snprintf(p, last - p,
                     "heavybag_up 1\n"
                     "heavybag_uptime_seconds %T\n"
                     "heavybag_last_reload_timestamp %T\n",
                     now - snap->start_time, snap->last_reload_time);

    if (geo_db != NULL) {
        p = ngx_snprintf(p, last - p,
                         "heavybag_geo_networks %uz\n"
                         "heavybag_geo_db_size_bytes %uz\n",
                         (size_t) (geo_db->block_len[NGX_HTTP_HEAVYBAG_GEO_ND] / 12),
                         geo_db->map_size);
    }

    p = ngx_snprintf(p, last - p,
                     "heavybag_http_requests_total %uA\n"
                     "heavybag_http_allowed_total %uA\n"
                     "heavybag_http_allowlist_hits_total %uA\n"
                     "heavybag_http_verified_bot_geo_bypass_total %uA\n"
                     "heavybag_http_rdns_lookups_total %uA\n"
                     "heavybag_http_rdns_cache_hits_total %uA\n"
                     "heavybag_http_rdns_verified_total %uA\n"
                     "heavybag_http_rdns_failed_total %uA\n",
                     (ngx_atomic_uint_t) snap->http_requests_total,
                     (ngx_atomic_uint_t) snap->http_allowed,
                     (ngx_atomic_uint_t) snap->http_allowlist_hits,
                     (ngx_atomic_uint_t) snap->http_verified_bot_geo_bypass,
                     (ngx_atomic_uint_t) snap->http_rdns_lookups,
                     (ngx_atomic_uint_t) snap->http_rdns_cache_hits,
                     (ngx_atomic_uint_t) snap->http_rdns_verified,
                     (ngx_atomic_uint_t) snap->http_rdns_failed);

    for (i = HEAVYBAG_REASON_NONE + 1; i < HEAVYBAG_REASON_MAX; i++) {
        p = ngx_snprintf(p, last - p,
                         "heavybag_http_blocked_total{reason=\"%V\"} %uA\n",
                         &ngx_http_heavybag_reason_str[i],
                         (ngx_atomic_uint_t) snap->http_blocked[i]);
    }

    for (i = HEAVYBAG_REASON_NONE + 1; i < HEAVYBAG_REASON_MAX; i++) {
        p = ngx_snprintf(p, last - p,
                         "heavybag_http_would_block_total{reason=\"%V\"} %uA\n",
                         &ngx_http_heavybag_reason_str[i],
                         (ngx_atomic_uint_t) snap->http_would_block[i]);
    }

    /*
     * Per-flag breakdown under a DISTINCT metric name (not the blocked_total
     * series): http_blocked[FLAG] bumps once per blocked request, flag_blocked[]
     * once per matched flag BIT, so re-using blocked_total here would make
     * sum(heavybag_http_blocked_total) double-count flag blocks. This is a
     * per-bit breakdown by design -- it does NOT sum to the flag aggregate.
     */
    for (i = 0; i < HEAVYBAG_FLAG_SLOTS; i++) {
        p = ngx_snprintf(p, last - p,
            "heavybag_http_blocked_flag_total{flag=\"%s\"} %uA\n",
            heavybag_flag_label[i],
            (ngx_atomic_uint_t) snap->flag_blocked[i]);
    }

    p = ngx_snprintf(p, last - p,
                     "heavybag_http_responses_total{code=\"403\"} %uA\n"
                     "heavybag_http_responses_total{code=\"404\"} %uA\n"
                     "heavybag_http_responses_total{code=\"444\"} %uA\n"
                     "heavybag_http_responses_total{code=\"429\"} %uA\n",
                     (ngx_atomic_uint_t) snap->http_resp_403,
                     (ngx_atomic_uint_t) snap->http_resp_404,
                     (ngx_atomic_uint_t) snap->http_resp_444,
                     (ngx_atomic_uint_t) snap->http_resp_429);

    for (i = 0; i < HEAVYBAG_UA_MAX; i++) {
        p = ngx_snprintf(p, last - p, "heavybag_ua_total{class=\"%V\"} %uA\n",
                         &ngx_http_heavybag_type_str[i],
                         (ngx_atomic_uint_t) snap->http_ua[i]);
    }

    for (i = 0; i < HEAVYBAG_CAT_MAX; i++) {
        p = ngx_snprintf(p, last - p,
                         "heavybag_ua_cat_total{category=\"%V\"} %uA\n",
                         ngx_http_heavybag_category_str((ngx_http_heavybag_ua_category_e) i),
                         (ngx_atomic_uint_t) snap->http_ua_cat[i]);
    }

    p = ngx_snprintf(p, last - p, "heavybag_ua_spoofed_total %uA\n",
                     (ngx_atomic_uint_t) snap->http_ua_spoofed);

    p = ngx_snprintf(p, last - p,
                     "heavybag_stream_connections_total %uA\n"
                     "heavybag_stream_allowed_total %uA\n",
                     (ngx_atomic_uint_t) snap->stream_connections_total,
                     (ngx_atomic_uint_t) snap->stream_allowed);

    for (i = HEAVYBAG_REASON_NONE + 1; i < HEAVYBAG_REASON_MAX; i++) {
        p = ngx_snprintf(p, last - p,
                         "heavybag_stream_denied_total{reason=\"%V\"} %uA\n",
                         &ngx_http_heavybag_reason_str[i],
                         (ngx_atomic_uint_t) snap->stream_denied[i]);
    }

    for (i = HEAVYBAG_REASON_NONE + 1; i < HEAVYBAG_REASON_MAX; i++) {
        p = ngx_snprintf(p, last - p,
                         "heavybag_stream_would_block_total{reason=\"%V\"} %uA\n",
                         &ngx_http_heavybag_reason_str[i],
                         (ngx_atomic_uint_t) snap->stream_would_block[i]);
    }

    p = ngx_snprintf(p, last - p,
                     "heavybag_cc_overflow_total %uA\n"
                     "heavybag_rate_overflow_total %uA\n",
                     (ngx_atomic_uint_t) snap->cc_overflow, rate_overflow);

    for (i = 0; i < HEAVYBAG_STAT_CC_SLOTS; i++) {
        if (snap->cc[i].cc16 == 0) {
            continue;
        }
        ngx_http_heavybag_cc_chars((uint16_t) snap->cc[i].cc16, cc);
        p = ngx_snprintf(p, last - p,
                         "heavybag_country_total{country=\"%c%c\"} %uA\n"
                         "heavybag_country_blocked_total{country=\"%c%c\"} %uA\n",
                         cc[0], cc[1], (ngx_atomic_uint_t) snap->cc[i].total,
                         cc[0], cc[1], (ngx_atomic_uint_t) snap->cc[i].blocked);
    }

    for (idx = 0; idx < nvhosts; idx++) {
        v = ngx_http_heavybag_stat_vhost(sh, idx);
        name = &cscfp[idx]->server_name;

        for (i = HEAVYBAG_REASON_NONE + 1; i < HEAVYBAG_REASON_MAX; i++) {
            p = ngx_snprintf(p, last - p, "heavybag_vhost_blocked_total{server=\"");
            p = ngx_http_heavybag_prom_escape(p, last, name->data, name->len);
            p = ngx_snprintf(p, last - p, "\",reason=\"%V\"} %uA\n",
                             &ngx_http_heavybag_reason_str[i],
                             (ngx_atomic_uint_t) v->blocked[i]);
        }
    }

#if (NGX_STAT_STUB)
    {
        extern ngx_atomic_t  *ngx_stat_active;
        extern ngx_atomic_t  *ngx_stat_reading;
        extern ngx_atomic_t  *ngx_stat_writing;
        extern ngx_atomic_t  *ngx_stat_waiting;
        extern ngx_atomic_t  *ngx_stat_accepted;
        extern ngx_atomic_t  *ngx_stat_handled;
        extern ngx_atomic_t  *ngx_stat_requests;

        p = ngx_snprintf(p, last - p,
                         "nginx_connections_active %uA\n"
                         "nginx_connections_reading %uA\n"
                         "nginx_connections_writing %uA\n"
                         "nginx_connections_waiting %uA\n"
                         "nginx_accepted_total %uA\n"
                         "nginx_handled_total %uA\n"
                         "nginx_requests_total %uA\n",
                         (ngx_atomic_uint_t) *ngx_stat_active,
                         (ngx_atomic_uint_t) *ngx_stat_reading,
                         (ngx_atomic_uint_t) *ngx_stat_writing,
                         (ngx_atomic_uint_t) *ngx_stat_waiting,
                         (ngx_atomic_uint_t) *ngx_stat_accepted,
                         (ngx_atomic_uint_t) *ngx_stat_handled,
                         (ngx_atomic_uint_t) *ngx_stat_requests);
    }
#endif

    return p;
}


ngx_int_t
ngx_http_heavybag_status_handler(ngx_http_request_t *r)
{
    u_char                      *p, *last;
    size_t                       size;
    ngx_int_t                    rc;
    ngx_buf_t                   *b;
    ngx_uint_t                   fmt, nvhosts;
    ngx_chain_t                  out;
    ngx_atomic_uint_t            rate_overflow;
    ngx_http_heavybag_stat_shm_t      snap;
    ngx_http_heavybag_stat_shm_t     *sh;
    ngx_http_heavybag_loc_conf_t     *wlcf;
    ngx_http_heavybag_main_conf_t    *wmcf;
    ngx_http_core_main_conf_t   *cmcf;
    ngx_http_core_srv_conf_t   **cscfp;
    ngx_http_heavybag_geo_db_t       *geo_db;

    if (!(r->method & (NGX_HTTP_GET|NGX_HTTP_HEAD))) {
        return NGX_HTTP_NOT_ALLOWED;
    }

    rc = ngx_http_discard_request_body(r);
    if (rc != NGX_OK) {
        return rc;
    }

    wmcf = ngx_http_get_module_main_conf(r, ngx_http_heavybag_module);
    wlcf = ngx_http_get_module_loc_conf(r, ngx_http_heavybag_module);
    cmcf = ngx_http_get_module_main_conf(r, ngx_http_core_module);

    sh = (wmcf->stat_zone != NULL) ? wmcf->stat_zone->data : NULL;
    if (sh == NULL) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "heavybag: status zone is not available");
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /* per-counter-atomic snapshot of the fixed section; NOT cross-counter
     * consistent (see ngx_http_heavybag_stat_snapshot). Per-vhost rows are read
     * live, straight out of the segment. */
    ngx_http_heavybag_stat_snapshot(&snap, sh);

    cscfp = cmcf->servers.elts;
    nvhosts = ngx_http_heavybag_status_nvhosts(wmcf->nvhosts,
                                               cmcf->servers.nelts,
                                               snap.nvhosts);

    geo_db = wlcf->rep.geo_db;
    fmt = ngx_http_heavybag_status_format(&r->uri);

    /* live read of the rate-limit table-saturation counter (separate zone) */
    rate_overflow = ngx_http_heavybag_rate_overflow(
        (wmcf->rate_zone != NULL) ? wmcf->rate_zone->data : NULL);

    size = ngx_http_heavybag_status_bufsize(nvhosts, cscfp);
    if (size == 0) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "heavybag: status buffer size overflow");
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    b = ngx_create_temp_buf(r->pool, size);
    if (b == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    p = b->pos;
    last = b->end;

    switch (fmt) {
    case HEAVYBAG_STAT_FMT_JSON:
        p = ngx_http_heavybag_status_json(p, last, &snap, sh, nvhosts, cscfp, geo_db,
                                     rate_overflow);
        r->headers_out.content_type = heavybag_stat_ct_json;
        break;
    case HEAVYBAG_STAT_FMT_PROMETHEUS:
        p = ngx_http_heavybag_status_prometheus(p, last, &snap, sh, nvhosts, cscfp,
                                           geo_db, rate_overflow);
        r->headers_out.content_type = heavybag_stat_ct_text;
        break;
    default:
        p = ngx_http_heavybag_status_plain(p, last, &snap, sh, nvhosts, cscfp,
                                      geo_db, rate_overflow);
        r->headers_out.content_type = heavybag_stat_ct_text;
        break;
    }

    b->last = p;
    b->last_buf = (r == r->main) ? 1 : 0;
    b->last_in_chain = 1;

    r->headers_out.status = NGX_HTTP_OK;
    r->headers_out.content_length_n = b->last - b->pos;
    r->headers_out.content_type_len = r->headers_out.content_type.len;

    rc = ngx_http_send_header(r);
    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
        return rc;
    }

    out.buf = b;
    out.next = NULL;

    return ngx_http_output_filter(r, &out);
}

#endif /* HEAVYBAG_STAT_CC_UNIT_TEST */
