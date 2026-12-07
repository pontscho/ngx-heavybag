/*
 * ngx_http_heavybag_module - shared reputation configuration + core
 *
 * One decision function feeds three heads: the HTTP PREACCESS phase, the
 * SMTP auth_http endpoint and the stream (L4) access phase. The reputation
 * inputs are gathered in ngx_heavybag_rep_conf_t, embedded in the HTTP location
 * conf and the stream server conf (the mail head reuses the HTTP one).
 *
 * This header is deliberately context-neutral (ngx_core only): it must be
 * includable from both the HTTP and the stream translation units without
 * pulling in ngx_http.h / ngx_stream.h.
 */

#ifndef _HEAVYBAG_REP_H_INCLUDED_
#define _HEAVYBAG_REP_H_INCLUDED_


#ifndef HEAVYBAG_REPUTATION_UNIT_TEST

#include <ngx_config.h>
#include <ngx_core.h>

#else

/*
 * Standalone unit-test shim (-DHEAVYBAG_REPUTATION_UNIT_TEST): substitute
 * nginx for the pure verdict-precedence core of
 * ngx_http_heavybag_reputation_check -- NO nginx / SSL headers. Same discipline
 * as the geo shim: it REPLACES nginx byte-compatibly, it never redefines its
 * semantics; the -Werror SSL module build stays the only correctness
 * contract. The config-time *_add() helpers in heavybag_reputation.c (which
 * need ngx_conf_t / ngx_array_create / ngx_ptocidr) are gated out of this TU
 * under the same guard, exactly as heavybag_geo.c gates its open()/verify path.
 *
 * The scalar/str types + the geo db/result structs come from the geo shim
 * (heavybag_geo.h under HEAVYBAG_GEO_UNIT_TEST), pulled in here so this header
 * and geo.h agree on ngx_str_t byte-for-byte; geo.h's include guard then stops
 * a second, conflicting definition when heavybag_reputation.c re-includes it.
 */
#include <sys/socket.h>
#ifndef HEAVYBAG_GEO_UNIT_TEST
#define HEAVYBAG_GEO_UNIT_TEST
#endif
#include "heavybag_geo.h"   /* u_char/ngx_int_t/ngx_uint_t/ngx_str_t + geo structs */

#define NGX_OK              0
#define NGX_ERROR          -1
#define NGX_DECLINED       -5
#define NGX_HTTP_FORBIDDEN  403
#define NGX_HTTP_NOT_FOUND  404

/* nginx's two-statement macro, verbatim (callers use it as a full statement) */
#define ngx_str_set(str, text)                                                \
    (str)->len = sizeof(text) - 1; (str)->data = (u_char *) text

/*
 * Mirrors nginx's struct ngx_array_s FIELD ORDER (elts, nelts, size, nalloc,
 * pool) so reputation_check's ->elts / ->nelts reads land at the right
 * offsets. The test fills elts/nelts; size/nalloc/pool are unused here.
 */
typedef struct {
    void        *elts;
    ngx_uint_t   nelts;
    size_t       size;
    ngx_uint_t   nalloc;
    void        *pool;
} ngx_array_t;

/* opaque CIDR vector; the test's ngx_cidr_match decides match vs miss */
typedef struct ngx_cidr_s ngx_cidr_t;

/*
 * Opaque ngx_conf_t: lets the shared config-helper prototypes below
 * (cidr_add/country_add/asn_add/flag_add/geo_open) parse. Their bodies are
 * gated out of this TU, and the test never calls them, so an incomplete type
 * is enough.
 */
typedef struct ngx_conf_s ngx_conf_t;

/* both provided by the test TU -- reputation_check's only external calls */
extern ngx_int_t ngx_cidr_match(struct sockaddr *sa, ngx_array_t *cidr);
extern void ngx_http_heavybag_geo_lookup(ngx_http_heavybag_geo_db_t *db,
    struct sockaddr *sa, ngx_http_heavybag_geo_result_t *res);

#endif


/* full type lives in heavybag_geo.h; only the pointer is stored here */
struct ngx_http_heavybag_geo_db_s;


typedef struct {
    struct ngx_http_heavybag_geo_db_s  *geo_db;     /* waf_geo_db               */
    ngx_array_t                   *block_cc;   /* uint16 packed CC, block  */
    ngx_array_t                   *flag_cc;    /* special CC (flag_block)  */
    ngx_array_t                   *allow_cc;   /* uint16 packed CC, allow  */
    ngx_array_t                   *block_asn;  /* uint32 ASN, block        */
    uint16_t                       flag_mask;  /* libloc flags to block    */
    ngx_array_t                   *blocklist;  /* ngx_cidr_t -> deny       */
    ngx_array_t                   *allowlist;  /* ngx_cidr_t -> allow      */
    /*
     * waf_flag_block set-marker. flag_mask, flag_cc and flag_block_unknown are
     * the three parts of ONE directive (a bit-carrying flag; a special source
     * code such as Tor's T1, which has no bit; and the "no geo record at all"
     * case), so none of them is a usable "was it set here?" sentinel on its
     * own: `waf_flag_block tor` leaves flag_mask == 0. This explicit marker is
     * the sentinel the merge keys off - see ngx_http_heavybag_rep_conf_merge().
     */
    unsigned                       flag_block_set:1;
    /*
     * `waf_flag_block unknown`: deny a source the geo database has no record
     * for. OFF by default -- deny-list semantics let an unresolvable source
     * through (AWS WAF's "XX" label matches no country list; Cloudflare
     * exposes "XX" for the operator to name next to "T1"). Whitelist mode
     * (allow_cc) is fail-closed on its own and ignores this bit.
     */
    unsigned                       flag_block_unknown:1;
} ngx_heavybag_rep_conf_t;


/*
 * Block/deny reason - the single source of truth feeding the per-reason
 * counter index, the $waf_reason variable token and the human log string.
 * Lives here (ngx_core-only header) so the stream translation unit sees it
 * without pulling in ngx_http.h. Keep in lockstep with
 * ngx_http_heavybag_reason_str[] in ngx_http_heavybag_module.c
 * (HEAVYBAG_REASON_MAX == that table's cardinality).
 */
typedef enum {
    HEAVYBAG_REASON_NONE = 0,       /* allowed: no rule matched          */
    HEAVYBAG_REASON_ALLOWLIST,      /* allowlist CIDR short-circuit      */
    HEAVYBAG_REASON_BLOCKLIST,      /* static blocklist CIDR (403)       */
    HEAVYBAG_REASON_GEO,            /* geo country block (403)           */
    HEAVYBAG_REASON_GEO_WHITELIST,  /* geo whitelist miss (404)          */
    HEAVYBAG_REASON_FLAG,           /* libloc network flag (403)         */
    HEAVYBAG_REASON_SCANNER_UA,     /* scanner / hostile UA (404)        */
    HEAVYBAG_REASON_EMPTY_UA,       /* missing / empty UA (404)          */
    HEAVYBAG_REASON_SCANNER_PATH,   /* scanner path regex (404/403/444)  */
    HEAVYBAG_REASON_ASN,            /* ASN block (403)                   */
    HEAVYBAG_REASON_METHOD,         /* HTTP method filter (404)          */
    HEAVYBAG_REASON_ARGS,           /* query-string signature (404/403/444) */
    HEAVYBAG_REASON_COOKIE,         /* Cookie signature (404/403/444)       */
    HEAVYBAG_REASON_REFERER,        /* Referer signature (404/403/444)      */
    HEAVYBAG_REASON_FAKE_BOT,       /* claimed crawler outside published CIDR (403) */
    HEAVYBAG_REASON_RATE_LIMIT,     /* per-IP token-bucket over limit (429)         */
    HEAVYBAG_REASON_SPOOF,          /* UA<->TLS (JA4) fingerprint mismatch (403)    */
    /*
     * ALLOWED reason (like ALLOWLIST, never a block): a geo-whitelist verdict
     * lifted for a CIDR-verified crawler (waf_geo_whitelist_verified_bot, HTTP
     * only). Set by the PREACCESS handler, never by reputation_check(), so the
     * stream / mail heads cannot produce it; its blocked / would_block / denied
     * slots exist only because every per-reason array is HEAVYBAG_REASON_MAX
     * wide, and stay 0.
     */
    HEAVYBAG_REASON_VERIFIED_BOT,
    HEAVYBAG_REASON_MAX
} ngx_http_heavybag_reason_e;


/*
 * WAF gate mode (the `waf` / `waf_stream` directive). Three-state enum so a
 * config can observe-only (detect) without blocking. `on` is an alias for
 * enforce (backward compatibility). Fail-CLOSED invariant: detect is the ONLY
 * non-blocking value; any other value takes the blocking path.
 */
#define HEAVYBAG_MODE_OFF      0
#define HEAVYBAG_MODE_DETECT   1
#define HEAVYBAG_MODE_ENFORCE  2


/*
 * Write-only side data filled by ngx_http_heavybag_reputation_check(): the caller
 * passes a stack instance, or NULL when it wants no side data (the SMTP-auth
 * head). It never alters the control flow / verdict; every write is
 * NULL-guarded. Primitive geo fields only (country/flags) - the full
 * ngx_http_heavybag_geo_result_t lives in heavybag_geo.h, invisible to the stream TU.
 */
typedef struct {
    ngx_http_heavybag_reason_e  reason;      /* set on every return path           */
    u_char                 country[2];  /* copied from res.country; {0,0}=none */
    uint16_t               flags;       /* copied from res.flags              */
    uint32_t               asn;         /* copied from res.asn; 0=unknown     */
    unsigned               geo_valid:1; /* a geo lookup actually ran          */
} ngx_http_heavybag_verdict_t;


/*
 * Verdict for *sa. Returns NGX_DECLINED to allow, or a forbidden status to
 * deny: NGX_HTTP_FORBIDDEN (403) for blocklist / network-flag / geo-block,
 * NGX_HTTP_NOT_FOUND (404) for a geo-whitelist miss. On deny *reason is set
 * to a static description for logging / Auth-Status. The numeric codes are
 * HTTP values; non-HTTP heads key off "!= NGX_DECLINED" and the reason.
 *
 * *out (when non-NULL) receives the reason enum on every return path, plus
 * the geo country/flags and geo_valid when a lookup actually ran. It is
 * write-only side data that never changes the verdict; the SMTP-auth head
 * passes NULL, so every out-> write is NULL-guarded.
 */
ngx_int_t ngx_http_heavybag_reputation_check(ngx_heavybag_rep_conf_t *rep,
    struct sockaddr *sa, ngx_str_t *reason, ngx_http_heavybag_verdict_t *out);

/* Append a "addr/prefix" CIDR to *arr (created on first use). */
ngx_int_t ngx_http_heavybag_cidr_add(ngx_conf_t *cf, ngx_array_t **arr,
    ngx_str_t *text);

/* Append an ISO-3166 alpha-2 country code (packed uint16) to *arr. */
ngx_int_t ngx_http_heavybag_country_add(ngx_conf_t *cf, ngx_array_t **arr,
    ngx_str_t *cc);

/* Append a decimal autonomous-system number (uint32) to *arr. */
ngx_int_t ngx_http_heavybag_asn_add(ngx_conf_t *cf, ngx_array_t **arr,
    ngx_str_t *val);

/* Map a flag name (anonymous-proxy/satellite/anycast/drop/tor) into *rep. */
ngx_int_t ngx_http_heavybag_flag_add(ngx_conf_t *cf, ngx_heavybag_rep_conf_t *rep,
    ngx_str_t *tok);

/*
 * Open and mmap the libloc geo database at *path (config-time); NULL on
 * error (already logged). Defined in heavybag_geo.c. Re-declared here (the full
 * ngx_http_heavybag_geo_db_t type lives in heavybag_geo.h) so the stream head can wire
 * waf_geo_db without including the HTTP-flavoured heavybag_geo.h / ngx_http.h.
 */
struct ngx_http_heavybag_geo_db_s *ngx_http_heavybag_geo_open(ngx_conf_t *cf,
    ngx_str_t *path);


/*
 * Shared reputation config layer (rep-conf-01). The HTTP location conf and
 * the stream server conf embed the SAME ngx_heavybag_rep_conf_t, so the merge
 * step, the fail-closed validation and every waf_* reputation directive are
 * implemented once here; each head keeps a two-line wrapper that dereferences
 * its own conf struct. Both heads therefore inherit and validate identically
 * -- the two hand-written copies had already drifted apart.
 */

/* Inherit every reputation field this level left unset from *prev. Pure (no
 * nginx): callable from the standalone unit TU. */
void ngx_http_heavybag_rep_conf_merge(ngx_heavybag_rep_conf_t *prev,
    ngx_heavybag_rep_conf_t *conf);

/* 1 when a geo-dependent deny policy is configured without a geo database
 * (the fail-closed predicate behind *_rep_conf_validate). Pure. */
ngx_uint_t ngx_http_heavybag_rep_conf_needs_geo(ngx_heavybag_rep_conf_t *rep);

/*
 * Config-time validation: rejects a geo-dependent deny policy with no geo
 * database (it would silently fail open). MUST run AFTER the merge, so it
 * judges the full effective config. Returns NGX_CONF_OK / NGX_CONF_ERROR.
 */
char *ngx_http_heavybag_rep_conf_validate(ngx_conf_t *cf,
    ngx_heavybag_rep_conf_t *rep);

/*
 * Shared directive workers. Each reads cf->args itself and returns an nginx
 * setter result (NGX_CONF_OK / NGX_CONF_ERROR / "is duplicate"), so the HTTP
 * and stream setters are pure delegation.
 */
char *ngx_http_heavybag_rep_set_geo_db(ngx_conf_t *cf,
    ngx_heavybag_rep_conf_t *rep);
char *ngx_http_heavybag_rep_set_geo_block(ngx_conf_t *cf,
    ngx_heavybag_rep_conf_t *rep);
char *ngx_http_heavybag_rep_set_geo_whitelist(ngx_conf_t *cf,
    ngx_heavybag_rep_conf_t *rep);
char *ngx_http_heavybag_rep_set_asn_block(ngx_conf_t *cf,
    ngx_heavybag_rep_conf_t *rep);
char *ngx_http_heavybag_rep_set_flag_block(ngx_conf_t *cf,
    ngx_heavybag_rep_conf_t *rep);
char *ngx_http_heavybag_rep_set_blocklist(ngx_conf_t *cf,
    ngx_heavybag_rep_conf_t *rep);
char *ngx_http_heavybag_rep_set_allowlist(ngx_conf_t *cf,
    ngx_heavybag_rep_conf_t *rep);


/*
 * Lock-free status-counter helpers shared with the STREAM head.
 *
 * The shm layout type (ngx_http_heavybag_stat_shm_t) is HTTP-only - it sizes
 * arrays with HEAVYBAG_UA_MAX etc. and lives in heavybag_status.h, which pulls in
 * ngx_http.h. The stream translation unit must stay ngx_core-only, so it
 * pokes the SAME zone through these opaque-pointer helpers (defined in the
 * HTTP unit where the full struct is visible) and never sees the struct.
 * *shm is the resolved zone->data (NULL-safe: a NULL shm is a no-op).
 */
void ngx_http_heavybag_stat_cc_bump(void *shm, uint16_t cc16, ngx_uint_t blocked);
void ngx_http_heavybag_stat_stream_bump(void *shm, ngx_http_heavybag_reason_e reason,
    ngx_uint_t denied);

/*
 * STREAM-safe detect-mode counter: bump stream_would_block[reason] in the shm
 * zone without the stream TU seeing ngx_http_heavybag_stat_shm_t. Mirrors
 * ngx_http_heavybag_stat_stream_bump; defined in the HTTP unit. NULL shm is a no-op.
 */
void ngx_http_heavybag_stat_stream_would_block(void *shm,
    ngx_http_heavybag_reason_e reason);


#endif /* _HEAVYBAG_REP_H_INCLUDED_ */
