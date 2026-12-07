/*
 * ngx_http_heavybag_module - edge firewall for nginx
 *
 * Module glue: the single ngx_module_t, directives, configuration
 * create/merge, postconfiguration (phase + header-filter install) and
 * the master/worker init hooks (geo-DB load). Phase handlers are thin
 * and dispatch into the per-concern cores.
 */

#include "ngx_http_heavybag.h"
#include "heavybag_match.h"
#include "heavybag_spoof.h"
#include "heavybag_geo.h"
#include "heavybag_reputation.h"
#include "heavybag_authhttp.h"
#include "heavybag_status.h"
#include "heavybag_rate.h"
#include "heavybag_ja4.h"
#include "heavybag_ua_parse.h"

#if (NGX_HTTP_SSL)
#include <ngx_http_ssl_module.h>
#endif


#define NGX_HTTP_HEAVYBAG_DEFAULT_TOKEN  "Apache/2.4.68 (Unix)"


#if (NGX_HTTP_SSL)
/*
 * SSL ex-data index holding the per-connection JA4 string (an ngx_str_t* from
 * the connection pool, set by the client_hello callback at handshake time).
 * Allocated once in postconfiguration; -1 until then -> $waf_ja4_hash unset.
 */
static int  ngx_http_heavybag_ja4_ssl_index = -1;
#endif

/* saved next-in-chain for the opt-in X-WAF-Reason header filter; installed in
 * postconfiguration (see ngx_http_heavybag_reason_header_filter). The reason
 * filter is SSL-independent and is installed/dereferenced unconditionally, so
 * this pointer MUST live OUTSIDE the NGX_HTTP_SSL guard -- otherwise
 * --without-http_ssl_module fails to compile the whole .so. */
static ngx_http_output_header_filter_pt  ngx_http_heavybag_next_reason_filter;


/*
 * enum -> $waf_type string, indexed by ngx_http_heavybag_ua_e. The list-backed
 * categories occupy [0, HEAVYBAG_UA_LIST_MAX); REGULAR and EMPTY follow. A hit is
 * returned by reference (static literal), never copied.
 */
ngx_str_t  ngx_http_heavybag_type_str[HEAVYBAG_UA_MAX] = {
    ngx_string("scanner"),
    ngx_string("ai-crawler"),
    ngx_string("crawler"),
    ngx_string("bot"),
    ngx_string("regular"),
    ngx_string("empty")
};


/*
 * enum -> $waf_reason string, indexed by ngx_http_heavybag_reason_e. The single
 * source of truth (heavybag_rep.h) also indexes the per-reason counters; this
 * table only renders the token. A hit is returned by reference (static
 * literal), never copied. Must stay in lockstep with ngx_http_heavybag_reason_e.
 */
ngx_str_t  ngx_http_heavybag_reason_str[HEAVYBAG_REASON_MAX] = {
    ngx_string("none"),
    ngx_string("allowlist"),
    ngx_string("blocklist"),
    ngx_string("geo"),
    ngx_string("geo_whitelist"),
    ngx_string("flag"),
    ngx_string("scanner_ua"),
    ngx_string("empty_ua"),
    ngx_string("scanner_path"),
    ngx_string("asn"),
    ngx_string("method"),
    ngx_string("args"),
    ngx_string("cookie"),
    ngx_string("referer"),
    ngx_string("fake_bot"),
    ngx_string("rate_limit"),
    ngx_string("spoof"),
    ngx_string("verified_bot")
};


/*
 * `waf` / `waf_stream` directive mode. Three-state so a config can observe
 * without blocking (detect). `on` is an alias for enforce (backward compat).
 * Fail-CLOSED: detect is the ONLY non-blocking value (see
 * ngx_http_heavybag_finalize_decision); any other value blocks.
 */
static ngx_conf_enum_t  ngx_http_heavybag_mode[] = {
    { ngx_string("off"),     HEAVYBAG_MODE_OFF     },
    { ngx_string("detect"),  HEAVYBAG_MODE_DETECT  },
    { ngx_string("enforce"), HEAVYBAG_MODE_ENFORCE },
    { ngx_string("on"),      HEAVYBAG_MODE_ENFORCE },
    { ngx_null_string, 0 }
};


/* waf_allowlist_scope full|reputation (see HEAVYBAG_ALLOWLIST_* in the header). */
static ngx_conf_enum_t  ngx_http_heavybag_allowlist_scope[] = {
    { ngx_string("full"),       HEAVYBAG_ALLOWLIST_FULL       },
    { ngx_string("reputation"), HEAVYBAG_ALLOWLIST_REPUTATION },
    { ngx_null_string, 0 }
};


static ngx_int_t ngx_http_heavybag_postread_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_heavybag_preaccess_handler(ngx_http_request_t *r);

static void *ngx_http_heavybag_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_heavybag_merge_loc_conf(ngx_conf_t *cf, void *parent,
    void *child);
static char *ngx_http_heavybag_set_scanner_list(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_heavybag_set_ua_list(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_heavybag_set_verified_bot(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_heavybag_set_verified_bot_rdns(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_heavybag_set_rdns_cache(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_heavybag_set_ja4_list(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_heavybag_set_sig_list(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_heavybag_set_geo_db(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_heavybag_set_geo_block(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_heavybag_set_asn_block(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_heavybag_set_method_allow(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_heavybag_set_method_deny(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_heavybag_set_geo_whitelist(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_heavybag_set_flag_block(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_heavybag_set_trusted_proxy(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_heavybag_set_blocklist(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_heavybag_set_allowlist(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_heavybag_set_mail_auth(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_heavybag_set_mail_backend(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_heavybag_set_mail_secret(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_heavybag_set_status(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_heavybag_set_rate_zone(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_heavybag_set_rate_limit(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static ngx_int_t ngx_http_heavybag_preconfiguration(ngx_conf_t *cf);
static ngx_int_t ngx_http_heavybag_postconfiguration(ngx_conf_t *cf);
static ngx_int_t ngx_http_heavybag_reason_header_filter(ngx_http_request_t *r);
static void *ngx_http_heavybag_create_main_conf(ngx_conf_t *cf);
static char *ngx_http_heavybag_init_main_conf(ngx_conf_t *cf, void *conf);
static void *ngx_http_heavybag_create_srv_conf(ngx_conf_t *cf);
static char *ngx_http_heavybag_merge_srv_conf(ngx_conf_t *cf, void *parent,
    void *child);
static ngx_int_t ngx_http_heavybag_stat_init_zone(ngx_shm_zone_t *shm_zone,
    void *data);
static ngx_int_t ngx_http_heavybag_stat_assign_vhosts(ngx_conf_t *cf);
static ngx_int_t ngx_http_heavybag_stat_add_zone(ngx_conf_t *cf);
static ngx_int_t ngx_http_heavybag_type_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_heavybag_country_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_heavybag_reason_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_heavybag_asn_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_heavybag_ja4_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_heavybag_ua_browser_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_heavybag_ua_browser_version_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_heavybag_ua_category_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_heavybag_ua_vendor_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_heavybag_ua_spoofed_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);


static ngx_command_t  ngx_http_heavybag_commands[] = {

    { ngx_string("waf"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_enum_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_heavybag_loc_conf_t, mode),
      &ngx_http_heavybag_mode },

    { ngx_string("waf_bot_block"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_heavybag_loc_conf_t, bot_block),
      NULL },

    { ngx_string("waf_fake_bot_block"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_heavybag_loc_conf_t, fake_bot_block),
      NULL },

    /* waf_geo_whitelist_verified_bot on|off: let a crawler / ai_crawler whose
     * client IP is inside its class's waf_verified_bot CIDR list pass a
     * waf_geo_whitelist miss (HTTP only). Lifts that one verdict; flags / ASN /
     * flag_cc / blocklist and every later stage still apply. */
    { ngx_string("waf_geo_whitelist_verified_bot"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_heavybag_loc_conf_t, geo_whitelist_verified_bot),
      NULL },

    /* waf_verified_bot_rdns <crawler|ai_crawler> <suffix>...: forward-confirmed
     * reverse DNS fallback for the geo-whitelist lift above, for crawlers that
     * publish no IP list. Asynchronous (nginx core resolver); needs
     * waf_rdns_cache in http{} and a `resolver` for the location. */
    { ngx_string("waf_verified_bot_rdns"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_2MORE,
      ngx_http_heavybag_set_verified_bot_rdns,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    /* waf_rdns_cache zone=<size> [valid=<time>] [invalid=<time>]: the shared
     * FCrDNS result cache (http{} only), keyed by client address. */
    { ngx_string("waf_rdns_cache"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE123,
      ngx_http_heavybag_set_rdns_cache,
      NGX_HTTP_MAIN_CONF_OFFSET,
      0,
      NULL },

    /* waf_spoof_block on|off: block (403) a request whose UA<->TLS (JA4)
     * fingerprints disagree (ctx->is_spoofed). detect/enforce is governed by the
     * master `waf` mode through the finalizer, like the other per-feature flags. */
    { ngx_string("waf_spoof_block"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_heavybag_loc_conf_t, spoof_block),
      NULL },

    /* waf_mail_failopen on|off: governs the SMTP auth_http endpoint's behaviour
     * when an AUTHENTICATED caller (see waf_mail_trusted_secret) sends a
     * missing / unparseable Client-IP.
     *
     * THE DEFAULT IS ON = FAIL-OPEN, and the consequence is deliberate and
     * worth stating plainly: such an auth request is ALLOWED WITHOUT ANY WAF
     * JUDGEMENT -- no reputation check, no rate limit -- so that a malformed
     * header can never break mail delivery. It is WARN-logged ("mail auth
     * without parseable Client-IP, allowing") and, having reached no verdict,
     * is not counted in the /waf/status totals.
     *
     * Keeping the fail-open default is low-stakes because the shared-secret
     * trust model (waf_mail_trusted_secret, SV11) already closes the evasion
     * vector this edge used to expose: an unauthenticated local process cannot
     * reach the fail-open branch at all -- its Client-IP is ignored and it is
     * judged on its own peer address. The residual case is a genuinely
     * authenticated proxy that omits Client-IP.
     *
     * off makes that single edge fail CLOSED (deny, Auth-Status "mail
     * client-ip missing") for operators who would rather drop an
     * unattributable mail auth than let it through unjudged. */
    { ngx_string("waf_mail_failopen"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_heavybag_loc_conf_t, mail_failopen),
      NULL },

    /* waf_allowlist_scope full|reputation: how far a waf_allowlist CIDR hit
     * short-circuits the pipeline (full = skip every stage; default full). */
    { ngx_string("waf_allowlist_scope"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_enum_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_heavybag_loc_conf_t, allowlist_scope),
      &ngx_http_heavybag_allowlist_scope },

    { ngx_string("waf_scanner_list"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_heavybag_set_scanner_list,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    /* UA signature lists: one shared setter, category carried in cmd->post */
    { ngx_string("waf_scanner_ua_list"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_heavybag_set_ua_list,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      (void *) HEAVYBAG_UA_SCANNER },

    { ngx_string("waf_ai_crawler_list"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_heavybag_set_ua_list,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      (void *) HEAVYBAG_UA_AI_CRAWLER },

    { ngx_string("waf_crawler_list"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_heavybag_set_ua_list,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      (void *) HEAVYBAG_UA_CRAWLER },

    { ngx_string("waf_bot_list"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_heavybag_set_ua_list,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      (void *) HEAVYBAG_UA_BOT },

    /* verified-bot CIDR allowlist: "waf_verified_bot <class> <cidr-path>" --
     * the class string maps to a UA enum, so one directive covers every
     * positively verifiable class (crawler / ai_crawler) */
    { ngx_string("waf_verified_bot"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE2,
      ngx_http_heavybag_set_verified_bot,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    /* request-field signature lists: one shared setter, subject in cmd->post */
    { ngx_string("waf_args_list"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_heavybag_set_sig_list,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      (void *) HEAVYBAG_SIG_ARGS },

    { ngx_string("waf_cookie_list"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_heavybag_set_sig_list,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      (void *) HEAVYBAG_SIG_COOKIE },

    { ngx_string("waf_referer_list"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_heavybag_set_sig_list,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      (void *) HEAVYBAG_SIG_REFERER },

    { ngx_string("waf_server_token"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_str_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_heavybag_loc_conf_t, server_token),
      NULL },

    /* X-WAF-Reason debug header: OFF by default (no verdict disclosure in
     * production); the replay/test harness turns it on. */
    { ngx_string("waf_reason_header"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_heavybag_loc_conf_t, reason_header),
      NULL },

    { ngx_string("waf_geo_db"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_heavybag_set_geo_db,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("waf_geo_block"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_heavybag_set_geo_block,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("waf_asn_block"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_heavybag_set_asn_block,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("waf_method_allow"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_heavybag_set_method_allow,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("waf_method_deny"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_heavybag_set_method_deny,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("waf_geo_whitelist"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_heavybag_set_geo_whitelist,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("waf_flag_block"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_heavybag_set_flag_block,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("waf_trusted_proxy"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_heavybag_set_trusted_proxy,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("waf_blocklist"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_heavybag_set_blocklist,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("waf_allowlist"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_heavybag_set_allowlist,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("waf_mail_auth"),
      NGX_HTTP_LOC_CONF|NGX_CONF_NOARGS,
      ngx_http_heavybag_set_mail_auth,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("waf_mail_backend"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE2,
      ngx_http_heavybag_set_mail_backend,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    /* waf_mail_trusted_secret <token>: the shared secret that authenticates
     * the caller of the SMTP auth_http endpoint. Without it (the default) the
     * forwarded Client-IP is never trusted and the real connection peer is
     * judged -- fail-closed. See heavybag_authhttp.c's trust-model note. */
    { ngx_string("waf_mail_trusted_secret"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_heavybag_set_mail_secret,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("waf_status"),
      NGX_HTTP_LOC_CONF|NGX_CONF_NOARGS,
      ngx_http_heavybag_set_status,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    /* one process-wide per-IP rate-limit shm zone, declared in http{} and
     * shared with the stream head; must precede any waf_rate_limit use */
    { ngx_string("waf_rate_zone"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_http_heavybag_set_rate_zone,
      NGX_HTTP_MAIN_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("waf_rate_limit"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_heavybag_set_rate_limit,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    /* waf_ja4_list <path>: load the JA4 fingerprint -> coarse-TLS-family table
     * consumed by $waf_ua_is_spoofed. Optional: absent -> the JA4 half of the
     * spoof signal is inert (CIDR-only). */
    { ngx_string("waf_ja4_list"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_heavybag_set_ja4_list,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_heavybag_module_ctx = {
    ngx_http_heavybag_preconfiguration,     /* preconfiguration */
    ngx_http_heavybag_postconfiguration,    /* postconfiguration */

    ngx_http_heavybag_create_main_conf,     /* create main configuration */
    ngx_http_heavybag_init_main_conf,       /* init main configuration */

    ngx_http_heavybag_create_srv_conf,      /* create server configuration */
    ngx_http_heavybag_merge_srv_conf,       /* merge server configuration */

    ngx_http_heavybag_create_loc_conf,      /* create location configuration */
    ngx_http_heavybag_merge_loc_conf        /* merge location configuration */
};


ngx_module_t  ngx_http_heavybag_module = {
    NGX_MODULE_V1,
    &ngx_http_heavybag_module_ctx,          /* module context */
    ngx_http_heavybag_commands,             /* module directives */
    NGX_HTTP_MODULE,                   /* module type */
    NULL,                              /* init master */
    NULL,                              /* init module */
    NULL,                              /* init process */
    NULL,                              /* init thread */
    NULL,                              /* exit thread */
    NULL,                              /* exit process */
    NULL,                              /* exit master */
    NGX_MODULE_V1_PADDING
};


/*
 * Fetch the per-request heavybag ctx, allocating and attaching it on first
 * touch. Zeroed by ngx_pcalloc, so every lazy guard (classified, geo_done,
 * ua_parsed, ...) starts unset. Returns NULL only on pool-allocation failure;
 * callers in a handler map that to NGX_ERROR, variable getters to NGX_ERROR,
 * and the spoof filter to NGX_ERROR as well.
 */
ngx_http_heavybag_ctx_t *
ngx_http_heavybag_get_ctx(ngx_http_request_t *r)
{
    ngx_http_heavybag_ctx_t  *ctx;

    ctx = ngx_http_get_module_ctx(r, ngx_http_heavybag_module);
    if (ctx != NULL) {
        return ctx;
    }

    ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_heavybag_ctx_t));
    if (ctx == NULL) {
        return NULL;
    }

    ngx_http_set_ctx(r, ctx, ngx_http_heavybag_module);

    return ctx;
}


/*
 * Resolve the canonical client address (socket peer, or the X-Forwarded-For
 * real client when the peer is a trusted proxy). Lazy + cached in ctx so it is
 * correct on internal-redirect / named-location passes too: POST_READ does not
 * re-run there and r->ctx is zeroed, but r->connection->sockaddr and the XFF
 * header survive, so a fresh ctx re-resolves to the same address. Never NULL.
 *
 * On a redirect the first reader's loc_conf wins (result is cached): the trust
 * check keys on the socket peer, not the URI, so the answer is stable unless
 * trusted_proxy lists diverge per location.
 */
struct sockaddr *
ngx_http_heavybag_client_sa(ngx_http_request_t *r,
    ngx_http_heavybag_loc_conf_t *wlcf, ngx_http_heavybag_ctx_t *ctx)
{
    ngx_addr_t  addr;

    if (ctx->client_resolved) {
        return ctx->client_sa;
    }

    ctx->client_sa = r->connection->sockaddr;

    if (wlcf->trusted_proxy != NULL && r->headers_in.x_forwarded_for != NULL) {

        addr.sockaddr = r->connection->sockaddr;
        addr.socklen = r->connection->socklen;

        if (ngx_http_get_forwarded_addr(r, &addr,
                                        r->headers_in.x_forwarded_for, NULL,
                                        wlcf->trusted_proxy, 1)
            == NGX_OK)
        {
            ctx->client_sa = addr.sockaddr;
        }
    }

    ctx->client_resolved = 1;
    return ctx->client_sa;
}


/*
 * POST_READ phase. Resolve the canonical client address: the socket peer
 * by default, or -- only when the peer is a configured trusted proxy --
 * the real client taken from X-Forwarded-For. The result is stashed in
 * the request ctx for the reputation check to use.
 */
static ngx_int_t
ngx_http_heavybag_postread_handler(ngx_http_request_t *r)
{
    ngx_http_heavybag_ctx_t       *ctx;
    ngx_http_heavybag_loc_conf_t  *wlcf;

    if (r != r->main) {
        return NGX_DECLINED;
    }

    wlcf = ngx_http_get_module_loc_conf(r, ngx_http_heavybag_module);

    if (wlcf->mode == HEAVYBAG_MODE_OFF) {
        return NGX_DECLINED;
    }

    ctx = ngx_http_heavybag_get_ctx(r);
    if (ctx == NULL) {
        return NGX_ERROR;
    }

    /* prime the canonical client address on the main request; the lazy resolver
     * re-derives it on internal-redirect passes where this phase is skipped */
    (void) ngx_http_heavybag_client_sa(r, wlcf, ctx);

    return NGX_DECLINED;
}


/*
 * ngx_http_heavybag_stat_cc_bump() lives in heavybag_status.c (the status TU owns
 * the cc[] layout). Declared in heavybag_rep.h; isolated for unit testing via
 * HEAVYBAG_STAT_CC_UNIT_TEST (tests/unit/test-stat-cc.c).
 */


/*
 * Record a STREAM (L4) verdict: one connection counted, then either allowed
 * or denied[reason]. Opaque-pointer entry for the stream head; NULL zone is
 * a no-op.
 */
void
ngx_http_heavybag_stat_stream_bump(void *shm, ngx_http_heavybag_reason_e reason,
    ngx_uint_t denied)
{
    ngx_http_heavybag_stat_shm_t  *sh = shm;

    if (sh == NULL) {
        return;
    }

    (void) ngx_atomic_fetch_add(&sh->stream_connections_total, 1);

    if (!denied) {
        (void) ngx_atomic_fetch_add(&sh->stream_allowed, 1);
        return;
    }

    if ((ngx_uint_t) reason < HEAVYBAG_REASON_MAX) {
        (void) ngx_atomic_fetch_add(&sh->stream_denied[reason], 1);
    }
}


/*
 * Detect-mode STREAM counter: record what WOULD have been denied without
 * actually denying it. Opaque-pointer entry for the stream head (which never
 * sees ngx_http_heavybag_stat_shm_t); NULL zone is a no-op. Unlike
 * ngx_http_heavybag_stat_stream_bump it does NOT touch the connection/allowed
 * totals -- the detect path counts the connection as allowed separately.
 */
void
ngx_http_heavybag_stat_stream_would_block(void *shm, ngx_http_heavybag_reason_e reason)
{
    ngx_http_heavybag_stat_shm_t  *sh = shm;

    if (sh == NULL) {
        return;
    }

    if ((ngx_uint_t) reason < HEAVYBAG_REASON_MAX) {
        (void) ngx_atomic_fetch_add(&sh->stream_would_block[reason], 1);
    }
}


/* libloc flag bit -> flag_blocked[] slot (Tor has no bit; it is a CC verdict) */
static const uint16_t  heavybag_flag_bits[HEAVYBAG_FLAG_SLOTS] = {
    NGX_HTTP_HEAVYBAG_GEO_FLAG_ANON_PROXY,
    NGX_HTTP_HEAVYBAG_GEO_FLAG_SATELLITE,
    NGX_HTTP_HEAVYBAG_GEO_FLAG_ANYCAST,
    NGX_HTTP_HEAVYBAG_GEO_FLAG_DROP
};


/*
 * Record a blocked HTTP verdict: ctx state (so $waf_reason renders even with
 * no zone), then the global per-reason counter, the response-code counter
 * and the per-vhost slot. sh may be NULL (zone not yet populated). status is
 * the HTTP code being returned (403 / 404 / 444). reason is always a valid
 * enum value, so the array indexes need no extra bound check.
 */
static void
ngx_http_heavybag_stat_http_block(ngx_http_heavybag_stat_shm_t *sh, ngx_uint_t idx,
    ngx_http_heavybag_ctx_t *ctx, ngx_http_heavybag_reason_e reason, ngx_int_t status)
{
    ngx_http_heavybag_stat_vhost_t  *v;

    ctx->reason = reason;
    ctx->verdict_set = 1;

    if (sh == NULL) {
        return;
    }

    (void) ngx_atomic_fetch_add(&sh->http_blocked[reason], 1);

    switch (status) {
    case NGX_HTTP_FORBIDDEN:
        (void) ngx_atomic_fetch_add(&sh->http_resp_403, 1);
        break;
    case NGX_HTTP_NOT_FOUND:
        (void) ngx_atomic_fetch_add(&sh->http_resp_404, 1);
        break;
    case NGX_HTTP_CLOSE:
        (void) ngx_atomic_fetch_add(&sh->http_resp_444, 1);
        break;
    case NGX_HTTP_TOO_MANY_REQUESTS:
        (void) ngx_atomic_fetch_add(&sh->http_resp_429, 1);
        break;
    default:
        break;
    }

    if (idx < sh->nvhosts) {
        v = ngx_http_heavybag_stat_vhost(sh, idx);
        (void) ngx_atomic_fetch_add(&v->blocked[reason], 1);
    }
}


/*
 * Detect-aware block finalizer, the single chokepoint every HTTP block point
 * funnels through. In HEAVYBAG_MODE_DETECT the verdict is observed only: the
 * global would_block[reason] counter is bumped, ctx->reason is set (so
 * $waf_reason still renders the would-be verdict) and NGX_DECLINED is
 * returned so the request proceeds. In every other (blocking) mode the
 * standard block accounting runs (ngx_http_heavybag_stat_http_block) and block_code
 * is returned. FAIL-CLOSED: detect is the ONLY non-blocking branch; any
 * unexpected mode value blocks. sh / idx are re-resolved from r so callers
 * need not thread them through.
 *
 * cc16 is the caller's verdict country packed ISO-2 (0 when no geo lookup ran
 * or no record was found -- cc_bump is a no-op on 0), so the per-country
 * blocked counter is bumped HERE rather than re-pasted as an epilogue at every
 * block point. Both arms book the country from this same verdict-derived
 * cc16 (never from ctx->geo_done, which a rewrite-phase $waf_country read can
 * fill without the verdict having seen it), so the per-country counters are
 * booked at most once per request and only from the verdict's own geo result.
 */
static ngx_int_t
ngx_http_heavybag_finalize_decision(ngx_http_request_t *r, ngx_http_heavybag_ctx_t *ctx,
    ngx_http_heavybag_loc_conf_t *wlcf, ngx_http_heavybag_reason_e reason,
    ngx_int_t block_code, uint16_t cc16)
{
    ngx_uint_t                      idx;
    ngx_uint_t                      count;
    ngx_http_heavybag_stat_shm_t   *sh;
    ngx_http_heavybag_stat_vhost_t *v;
    ngx_http_heavybag_srv_conf_t   *wscf;
    ngx_http_heavybag_main_conf_t  *wmcf;

    wmcf = ngx_http_get_module_main_conf(r, ngx_http_heavybag_module);
    wscf = ngx_http_get_module_srv_conf(r, ngx_http_heavybag_module);
    sh = (wmcf->stat_zone != NULL) ? wmcf->stat_zone->data : NULL;
    idx = (wscf->stat_index < wmcf->nvhosts) ? wscf->stat_index : 0;

    /*
     * Count once per client request: internal redirects re-enter PREACCESS on
     * the same main request (r->internal == 1). The DECISION must re-run (the
     * URI changed) but the counters must not inflate, so all counting here is
     * gated on the original (r->internal == 0) hop. ctx->reason is set on every
     * hop so $waf_reason still renders the verdict. (observability-02)
     */
    count = (r->internal == 0);

    ctx->reason = reason;
    ctx->verdict_set = 1;

    if (wlcf->mode == HEAVYBAG_MODE_DETECT) {
        if (sh != NULL && count) {
            (void) ngx_atomic_fetch_add(&sh->http_would_block[reason], 1);

            /*
             * A detect would-block proceeds, so the request IS allowed: bump
             * http_allowed (and the vhost slot) too. would_block becomes a pure
             * overlay and the simple invariant requests_total == allowed +
             * sum(blocked) holds. (observability-01)
             */
            (void) ngx_atomic_fetch_add(&sh->http_allowed, 1);
            if (idx < sh->nvhosts) {
                v = ngx_http_heavybag_stat_vhost(sh, idx);
                (void) ngx_atomic_fetch_add(&v->allowed, 1);
            }

            /*
             * lifecycle-02: a detect would-block is accounted as allowed, so
             * the per-country slot must see it too -- total++ (blocked=0),
             * mirroring the enforce path's cc_bump(...,1) and the allowed:
             * label. The country is the caller's VERDICT country (cc16), the
             * same source the enforce arm below and the allowed: epilogue use,
             * NOT ctx->geo_done/ctx->country: a rewrite-phase $waf_country read
             * fills those ahead of PREACCESS, so an allowlist/blocklist early
             * return (verdict without a geo stage) would otherwise book a
             * country the verdict never saw. cc16==0 ({0,0}: no lookup or no
             * record) makes cc_bump a no-op.
             */
            ngx_http_heavybag_stat_cc_bump(sh, cc16, 0);
        }

        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "heavybag: would-block (%V) [detect]",
                      &ngx_http_heavybag_reason_str[reason]);

        return NGX_DECLINED;
    }

    if (count) {
        ngx_http_heavybag_stat_http_block(sh, idx, ctx, reason, block_code);

        /*
         * Per-country blocked counter for the enforce path, formerly pasted
         * after every one of the 11 block points. sh is non-NULL only when the
         * status zone exists and `count` re-applies the r->internal gate the
         * callers used to get from their own sh being NULL, so the counting
         * semantics are unchanged.
         */
        ngx_http_heavybag_stat_cc_bump(sh, cc16, 1);
    }

    return block_code;
}


/*
 * Case-insensitive lookup of the request method name in a config list of
 * non-standard method tokens (e.g. TRACK, DEBUG) that nginx does not parse
 * into an NGX_HTTP_* bit. NULL list -> no match.
 */
static ngx_int_t
ngx_http_heavybag_method_in_list(ngx_http_request_t *r, ngx_array_t *list)
{
    ngx_str_t   *names;
    ngx_uint_t   i;

    if (list == NULL) {
        return 0;
    }

    names = list->elts;

    for (i = 0; i < list->nelts; i++) {
        if (r->method_name.len == names[i].len
            && ngx_strncasecmp(r->method_name.data, names[i].data,
                               names[i].len) == 0)
        {
            return 1;
        }
    }

    return 0;
}


/* The request method is on the whitelist (standard bit or non-standard name). */
static ngx_int_t
ngx_http_heavybag_method_allowed(ngx_http_heavybag_loc_conf_t *wlcf,
    ngx_http_request_t *r)
{
    return (r->method & wlcf->allow_mask)
           || ngx_http_heavybag_method_in_list(r, wlcf->allow_list);
}


/* The request method is on the blacklist (standard bit or non-standard name). */
static ngx_int_t
ngx_http_heavybag_method_denied(ngx_http_heavybag_loc_conf_t *wlcf,
    ngx_http_request_t *r)
{
    return (r->method & wlcf->deny_mask)
           || ngx_http_heavybag_method_in_list(r, wlcf->deny_list);
}


/*
 * %-decode raw into an r->pool buffer, then match it against the action row
 * re_bucket. The scanner matches the already-decoded r->uri; r->args / Cookie
 * / Referer are raw, so we decode for byte-consistency (e.g. "%27union" must
 * match a "'union" pattern). An empty subject or a failed decode alloc yields
 * NGX_DECLINED (fail-open at the decode step only -- a genuine match still
 * blocks). Returns the scanner_lookup status code, or NGX_DECLINED on no hit.
 *
 * SINGLE-PASS DECODE CONTRACT (match-01): the subject is percent-decoded
 * EXACTLY ONCE before matching, mirroring nginx's own single decode of r->uri.
 * A double-encoded payload ("%2527union" -> "%27union" after one pass) does NOT
 * match a pattern written for the once-decoded bytes. This is intentional and
 * safe ONLY while nothing behind the WAF decodes a second time: the WAF matches
 * at the same decode depth the upstream sees. Backends MUST NOT percent-decode
 * request data again after nginx. (If a double-decoding upstream is ever
 * introduced, a bounded decode-to-fixed-point loop would go here.)
 */
static ngx_int_t
ngx_http_heavybag_sig_lookup_decoded(ngx_http_request_t *r, ngx_regex_t **re_bucket,
    ngx_str_t *raw)
{
    u_char     *dst, *src;
    ngx_str_t   dec;

    if (raw->len == 0) {
        return NGX_DECLINED;
    }

    dst = ngx_pnalloc(r->pool, raw->len);
    if (dst == NULL) {
        return NGX_DECLINED;
    }

    dec.data = dst;
    src = raw->data;
    ngx_unescape_uri(&dst, &src, raw->len, 0);   /* %XX -> byte, in place */
    dec.len = dst - dec.data;

    return ngx_http_heavybag_scanner_lookup(re_bucket, &dec);
}


/*
 * Run the cookie signature row against every Cookie request header value
 * (a client may send more than one), decoding each before the match. A
 * generic header walk -- not the version-dependent r->headers_in.cookie
 * slot -- so the build is independent of the nginx header-struct layout.
 * Returns the first match's status code, or NGX_DECLINED when none match.
 */
static ngx_int_t
ngx_http_heavybag_sig_cookie_lookup(ngx_http_request_t *r, ngx_regex_t **re_bucket)
{
    ngx_int_t         rc;
    ngx_uint_t        i;
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;

    part = &r->headers_in.headers.part;
    h = part->elts;

    for (i = 0; /* void */ ; i++) {

        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h = part->elts;
            i = 0;
        }

        if (h[i].key.len == sizeof("Cookie") - 1
            && ngx_strncasecmp(h[i].key.data, (u_char *) "Cookie",
                               sizeof("Cookie") - 1)
               == 0)
        {
            rc = ngx_http_heavybag_sig_lookup_decoded(r, re_bucket, &h[i].value);
            if (rc != NGX_DECLINED) {
                return rc;
            }
        }
    }

    return NGX_DECLINED;
}


/*
 * ---------------------------------------------------------------------------
 * Forward-confirmed reverse DNS (waf_verified_bot_rdns + waf_rdns_cache)
 *
 * FCrDNS for a client IP claiming a verifiable crawler class whose CIDR check
 * failed: PTR(ip) -> hostname; hostname must end in one of the class's
 * suffixes on a label boundary; A/AAAA(hostname) must contain the exact ip.
 * Runs on the nginx core resolver (clcf->resolver), never blocking the worker:
 * on a cache miss the PREACCESS handler starts the PTR lookup and returns
 * NGX_AGAIN (limit_req-delay style suspend), the resolver handlers chain the
 * forward lookup, write the shared cache and resume the phase engine. Any
 * failure / timeout / missing answer leaves the geo verdict standing.
 *
 * The cache is keyed by address only and stores the hostname with the
 * outcome, so the suffix policy -- which may differ per location / class --
 * is applied when the entry is READ:
 *   CONFIRMED    forward lookup contained the ip; verified iff the stored
 *                hostname matches the asking class's suffixes.
 *   UNCONFIRMED  PTR hostname matched none of the suffixes of the class that
 *                asked, so the forward step was skipped. Negative -- unless a
 *                class whose suffixes DO match asks later: then it is a miss
 *                and the lookup re-runs (and rewrites the entry).
 *   NEGATIVE     NXDOMAIN / invalid hostname / forward mismatch: negative for
 *                every class (the hostname is not confirmed).
 *   ERROR        timeout / SERVFAIL / resolver failure: negative, short TTL.
 * ---------------------------------------------------------------------------
 */

#define HEAVYBAG_RDNS_ERROR_TTL     60    /* s: errors / timeouts             */
#define HEAVYBAG_RDNS_MAX_PENDING   256   /* per-worker concurrent lookups    */
#define HEAVYBAG_RDNS_HOST_MAX      253   /* longest valid DNS name           */
#define HEAVYBAG_RDNS_EVICT_MAX     16    /* CONFIRMED evictions per insert   */
#define HEAVYBAG_RDNS_EVICT_SCAN    32    /* LRU-tail nodes scanned per pass  */

#define HEAVYBAG_RDNS_CONFIRMED     1
#define HEAVYBAG_RDNS_UNCONFIRMED   2
#define HEAVYBAG_RDNS_NEGATIVE      3
#define HEAVYBAG_RDNS_ERROR         4


typedef struct {
    ngx_rbtree_t       rbtree;
    ngx_rbtree_node_t  sentinel;
    ngx_queue_t        queue;           /* LRU: head = most recently used     */
} ngx_http_heavybag_rdns_sh_t;


typedef struct {
    ngx_http_heavybag_rdns_sh_t  *sh;
    ngx_slab_pool_t              *shpool;
    time_t                        valid;    /* CONFIRMED TTL (s)              */
    time_t                        invalid;  /* UNCONFIRMED / NEGATIVE TTL (s) */
} ngx_http_heavybag_rdns_cache_t;


typedef struct {
    ngx_rbtree_node_t  node;            /* key = crc32(family, addr)          */
    ngx_queue_t        queue;
    time_t             expire;
    u_char             family;          /* 4 / 6                              */
    u_char             status;          /* HEAVYBAG_RDNS_*                    */
    u_short            hlen;
    u_char             addr[16];
    u_char             host[1];         /* hlen bytes, lower-case             */
} ngx_http_heavybag_rdns_node_t;


/*
 * One FCrDNS lookup (PTR, then the forward A/AAAA), allocated from the
 * request pool and owned by it -- never by the module ctx. Every resolver ctx
 * started for it carries the job as rctx->data, and the job's pool cleanup
 * cancels whichever resolver ctx is still outstanding (exactly once: every
 * path that ends a resolver ctx clears job->rctx first) and gives back the
 * pending-cap slot (exactly once, via job->inflight).
 *
 * The request may outlive the module ctx that started the lookup: an
 * internal redirect (error_page, post_action after a client abort, ...)
 * zeroes r->ctx and re-runs the phases elsewhere. A resolver handler
 * therefore only acts on the request when ngx_http_heavybag_rdns_owned()
 * says the job is still the one that request is parked on; otherwise it just
 * releases the job's resources.
 */
typedef struct ngx_http_heavybag_rdns_job_s {
    ngx_http_request_t        *r;
    ngx_http_heavybag_ctx_t   *ctx;       /* the ctx that started the lookup  */
    ngx_resolver_ctx_t        *rctx;      /* outstanding resolver ctx or NULL */
    ngx_msec_t                 deadline;  /* start + resolver_timeout         */
    ngx_uint_t                 class;     /* UA class being verified          */
    ngx_sockaddr_t             sa;        /* client addr (normalized)         */
    socklen_t                  socklen;
    ngx_str_t                  host;      /* PTR name, lower-case             */
    unsigned                   rctx_addr:1; /* rctx is the PTR (addr) lookup  */
    unsigned                   sync:1;    /* inside ngx_resolve_addr/name     */
    unsigned                   inflight:1; /* holds a pending-cap slot        */
} ngx_http_heavybag_rdns_job_t;


/* per-worker count of lookups in flight (bounded by HEAVYBAG_RDNS_MAX_PENDING) */
static ngx_uint_t  ngx_http_heavybag_rdns_pending;


static void ngx_http_heavybag_rdns_ptr_handler(ngx_resolver_ctx_t *rctx);
static void ngx_http_heavybag_rdns_name_handler(ngx_resolver_ctx_t *rctx);


/*
 * stat-zone pointer for the rdns operation counters: NULL when there is no
 * zone, and NULL on an internal-redirect hop (r->internal) -- the same
 * once-per-client-request gate as every other http_* counter (the PREACCESS
 * sh resolution). The lookup / cache work itself still runs on the hop.
 */
static ngx_http_heavybag_stat_shm_t *
ngx_http_heavybag_rdns_stat(ngx_http_request_t *r)
{
    ngx_http_heavybag_main_conf_t  *wmcf;

    if (r->internal) {
        return NULL;
    }

    wmcf = ngx_http_get_module_main_conf(r, ngx_http_heavybag_module);

    return (wmcf->stat_zone != NULL) ? wmcf->stat_zone->data : NULL;
}


/*
 * Copy the canonical client address into dst (port zeroed), mapping an
 * IPv4-mapped IPv6 address to plain IPv4 so the PTR query, the forward
 * comparison and the cache key all see one form. AF_UNIX etc. -> DECLINED.
 * (The CIDR-based verification paths need no copy: ngx_cidr_match folds
 * ::ffff:a.b.c.d to AF_INET itself.)
 */
static ngx_int_t
ngx_http_heavybag_rdns_set_addr(ngx_sockaddr_t *dst, socklen_t *socklen,
    struct sockaddr *sa)
{
#if (NGX_HAVE_INET6)
    struct sockaddr_in6  *sin6;
#endif

    ngx_memzero(dst, sizeof(ngx_sockaddr_t));

    switch (sa->sa_family) {

    case AF_INET:
        dst->sockaddr_in.sin_family = AF_INET;
        dst->sockaddr_in.sin_addr = ((struct sockaddr_in *) sa)->sin_addr;
        *socklen = sizeof(struct sockaddr_in);
        return NGX_OK;

#if (NGX_HAVE_INET6)
    case AF_INET6:
        sin6 = (struct sockaddr_in6 *) sa;

        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            dst->sockaddr_in.sin_family = AF_INET;
            ngx_memcpy(&dst->sockaddr_in.sin_addr,
                       &sin6->sin6_addr.s6_addr[12], 4);
            *socklen = sizeof(struct sockaddr_in);
            return NGX_OK;
        }

        dst->sockaddr_in6.sin6_family = AF_INET6;
        dst->sockaddr_in6.sin6_addr = sin6->sin6_addr;
        *socklen = sizeof(struct sockaddr_in6);
        return NGX_OK;
#endif

    default:
        return NGX_DECLINED;
    }
}


/* cache key of a normalized address: family byte + 16 address bytes */
static uint32_t
ngx_http_heavybag_rdns_key(ngx_sockaddr_t *sa, u_char *family, u_char addr[16])
{
    u_char  buf[17];

    ngx_memzero(addr, 16);

#if (NGX_HAVE_INET6)
    if (sa->sockaddr.sa_family == AF_INET6) {
        *family = 6;
        ngx_memcpy(addr, &sa->sockaddr_in6.sin6_addr, 16);

    } else
#endif
    {
        *family = 4;
        ngx_memcpy(addr, &sa->sockaddr_in.sin_addr, 4);
    }

    buf[0] = *family;
    ngx_memcpy(&buf[1], addr, 16);

    return ngx_crc32_short(buf, sizeof(buf));
}


static ngx_int_t
ngx_http_heavybag_rdns_cmp(u_char family, u_char *addr,
    ngx_http_heavybag_rdns_node_t *n)
{
    if (family != n->family) {
        return (ngx_int_t) family - (ngx_int_t) n->family;
    }

    return ngx_memcmp(addr, n->addr, 16);
}


static void
ngx_http_heavybag_rdns_rbtree_insert(ngx_rbtree_node_t *temp,
    ngx_rbtree_node_t *node, ngx_rbtree_node_t *sentinel)
{
    ngx_rbtree_node_t              **p;
    ngx_http_heavybag_rdns_node_t   *n, *t;

    for ( ;; ) {

        if (node->key < temp->key) {
            p = &temp->left;

        } else if (node->key > temp->key) {
            p = &temp->right;

        } else {
            n = (ngx_http_heavybag_rdns_node_t *) node;
            t = (ngx_http_heavybag_rdns_node_t *) temp;

            p = (ngx_http_heavybag_rdns_cmp(n->family, n->addr, t) < 0)
                ? &temp->left : &temp->right;
        }

        if (*p == sentinel) {
            break;
        }

        temp = *p;
    }

    *p = node;
    node->parent = temp;
    node->left = sentinel;
    node->right = sentinel;
    ngx_rbt_red(node);
}


static ngx_http_heavybag_rdns_node_t *
ngx_http_heavybag_rdns_lookup_locked(ngx_http_heavybag_rdns_sh_t *sh,
    uint32_t hash, u_char family, u_char *addr)
{
    ngx_int_t                       rc;
    ngx_rbtree_node_t              *node, *sentinel;
    ngx_http_heavybag_rdns_node_t  *n;

    node = sh->rbtree.root;
    sentinel = sh->rbtree.sentinel;

    while (node != sentinel) {

        if (hash < node->key) {
            node = node->left;
            continue;
        }

        if (hash > node->key) {
            node = node->right;
            continue;
        }

        n = (ngx_http_heavybag_rdns_node_t *) node;

        rc = ngx_http_heavybag_rdns_cmp(family, addr, n);
        if (rc == 0) {
            return n;
        }

        node = (rc < 0) ? node->left : node->right;
    }

    return NULL;
}


static void
ngx_http_heavybag_rdns_delete_locked(ngx_http_heavybag_rdns_cache_t *cache,
    ngx_http_heavybag_rdns_node_t *n)
{
    ngx_queue_remove(&n->queue);
    ngx_rbtree_delete(&cache->sh->rbtree, &n->node);
    ngx_slab_free_locked(cache->shpool, n);
}


/*
 * Cache read. Returns the entry status (and copies its hostname into pool
 * memory) or 0 on a miss / expired entry. A hit is moved to the LRU head.
 * A hostname copy failure leaves host empty, which never matches a suffix:
 * fail closed.
 */
static ngx_uint_t
ngx_http_heavybag_rdns_cache_get(ngx_http_heavybag_rdns_cache_t *cache,
    ngx_sockaddr_t *sa, ngx_pool_t *pool, ngx_str_t *host)
{
    u_char                          family, addr[16];
    uint32_t                        hash;
    ngx_uint_t                      status;
    ngx_http_heavybag_rdns_node_t  *n;

    hash = ngx_http_heavybag_rdns_key(sa, &family, addr);

    host->len = 0;
    host->data = NULL;

    ngx_shmtx_lock(&cache->shpool->mutex);

    n = ngx_http_heavybag_rdns_lookup_locked(cache->sh, hash, family, addr);

    if (n == NULL || n->expire < ngx_time()) {
        ngx_shmtx_unlock(&cache->shpool->mutex);
        return 0;
    }

    ngx_queue_remove(&n->queue);
    ngx_queue_insert_head(&cache->sh->queue, &n->queue);

    status = n->status;

    if (n->hlen) {
        host->data = ngx_pnalloc(pool, n->hlen);
        if (host->data != NULL) {
            ngx_memcpy(host->data, n->host, n->hlen);
            host->len = n->hlen;
        }
    }

    ngx_shmtx_unlock(&cache->shpool->mutex);

    return status;
}


/*
 * The slab is full: make room for one node of `size` bytes. Bounded passes
 * over the LRU tail (at most HEAVYBAG_RDNS_EVICT_SCAN nodes each), trying
 * the allocation again after every eviction:
 *   1. expired entries;
 *   2. unexpired entries that are not CONFIRMED (negative / error /
 *      unconfirmed -- cheap for anyone to mint by rotating source addresses);
 *   3. only when the entry being inserted is itself CONFIRMED: up to
 *      HEAVYBAG_RDNS_EVICT_MAX unexpired CONFIRMED entries from the tail.
 * So a flood of never-confirming addresses can only displace its own kind,
 * never a genuine crawler's verdict; if the scanned tail holds nothing
 * evictable the insert fails (address left uncached -- re-resolved later).
 */
static ngx_http_heavybag_rdns_node_t *
ngx_http_heavybag_rdns_evict_locked(ngx_http_heavybag_rdns_cache_t *cache,
    size_t size, time_t now, ngx_uint_t confirmed)
{
    ngx_uint_t                      pass, i, evicted;
    ngx_queue_t                    *q, *prev, *sentinel;
    ngx_http_heavybag_rdns_node_t  *n, *p;

    sentinel = ngx_queue_sentinel(&cache->sh->queue);
    evicted = 0;

    for (pass = 0; pass < (confirmed ? 3 : 2); pass++) {

        q = ngx_queue_last(&cache->sh->queue);

        for (i = 0; i < HEAVYBAG_RDNS_EVICT_SCAN && q != sentinel; i++) {

            prev = ngx_queue_prev(q);
            n = ngx_queue_data(q, ngx_http_heavybag_rdns_node_t, queue);
            q = prev;

            if (pass == 0 && n->expire >= now) {
                continue;
            }

            if (pass == 1 && n->status == HEAVYBAG_RDNS_CONFIRMED) {
                continue;
            }

            if (pass == 2 && evicted++ >= HEAVYBAG_RDNS_EVICT_MAX) {
                break;
            }

            ngx_http_heavybag_rdns_delete_locked(cache, n);

            p = ngx_slab_alloc_locked(cache->shpool, size);
            if (p != NULL) {
                return p;
            }
        }
    }

    return NULL;
}


/*
 * Cache write (replace). Opportunistically drops up to two expired LRU-tail
 * entries; when the slab is full, ngx_http_heavybag_rdns_evict_locked makes
 * room without letting non-CONFIRMED entries displace CONFIRMED ones. A
 * failed insert just leaves the address uncached -- the next request
 * re-resolves; never fatal.
 */
static void
ngx_http_heavybag_rdns_cache_put(ngx_http_heavybag_rdns_cache_t *cache,
    ngx_sockaddr_t *sa, ngx_str_t *host, ngx_uint_t status)
{
    u_char                          family, addr[16];
    size_t                          size;
    time_t                          ttl, now;
    uint32_t                        hash;
    ngx_uint_t                      i;
    ngx_queue_t                    *q;
    ngx_http_heavybag_rdns_node_t  *n;

    switch (status) {
    case HEAVYBAG_RDNS_CONFIRMED:
        ttl = cache->valid;
        break;
    case HEAVYBAG_RDNS_ERROR:
        ttl = HEAVYBAG_RDNS_ERROR_TTL;
        break;
    default:
        ttl = cache->invalid;
        break;
    }

    if (ttl == 0) {
        return;   /* valid=0 / invalid=0: that outcome is not cached */
    }

    hash = ngx_http_heavybag_rdns_key(sa, &family, addr);
    now = ngx_time();
    size = offsetof(ngx_http_heavybag_rdns_node_t, host) + host->len;

    ngx_shmtx_lock(&cache->shpool->mutex);

    n = ngx_http_heavybag_rdns_lookup_locked(cache->sh, hash, family, addr);
    if (n != NULL) {
        ngx_http_heavybag_rdns_delete_locked(cache, n);
    }

    for (i = 0; i < 2 && !ngx_queue_empty(&cache->sh->queue); i++) {
        q = ngx_queue_last(&cache->sh->queue);
        n = ngx_queue_data(q, ngx_http_heavybag_rdns_node_t, queue);

        if (n->expire >= now) {
            break;
        }

        ngx_http_heavybag_rdns_delete_locked(cache, n);
    }

    n = ngx_slab_alloc_locked(cache->shpool, size);

    if (n == NULL) {
        n = ngx_http_heavybag_rdns_evict_locked(cache, size, now,
                                                status == HEAVYBAG_RDNS_CONFIRMED);
    }

    if (n == NULL) {
        ngx_shmtx_unlock(&cache->shpool->mutex);
        return;
    }

    n->node.key = hash;
    n->expire = now + ttl;
    n->family = family;
    n->status = (u_char) status;
    n->hlen = (u_short) host->len;
    ngx_memcpy(n->addr, addr, 16);
    if (host->len) {
        ngx_memcpy(n->host, host->data, host->len);
    }

    ngx_rbtree_insert(&cache->sh->rbtree, &n->node);
    ngx_queue_insert_head(&cache->sh->queue, &n->queue);

    ngx_shmtx_unlock(&cache->shpool->mutex);
}


/*
 * waf_rdns_cache zone init (limit_req pattern): reuse the previous cycle's
 * tree on reload, re-attach on shm.exists, else allocate a fresh one.
 */
static ngx_int_t
ngx_http_heavybag_rdns_init_zone(ngx_shm_zone_t *shm_zone, void *data)
{
    size_t                           len;
    ngx_http_heavybag_rdns_cache_t  *ocache = data;
    ngx_http_heavybag_rdns_cache_t  *cache;

    cache = shm_zone->data;

    if (ocache != NULL) {
        cache->sh = ocache->sh;
        cache->shpool = ocache->shpool;
        return NGX_OK;
    }

    cache->shpool = (ngx_slab_pool_t *) shm_zone->shm.addr;

    if (shm_zone->shm.exists) {
        cache->sh = cache->shpool->data;
        return NGX_OK;
    }

    cache->sh = ngx_slab_alloc(cache->shpool, sizeof(ngx_http_heavybag_rdns_sh_t));
    if (cache->sh == NULL) {
        return NGX_ERROR;
    }

    cache->shpool->data = cache->sh;

    ngx_rbtree_init(&cache->sh->rbtree, &cache->sh->sentinel,
                    ngx_http_heavybag_rdns_rbtree_insert);
    ngx_queue_init(&cache->sh->queue);

    len = sizeof(" in waf_rdns_cache zone \"\"") + shm_zone->shm.name.len;

    cache->shpool->log_ctx = ngx_slab_alloc(cache->shpool, len);
    if (cache->shpool->log_ctx == NULL) {
        return NGX_ERROR;
    }

    ngx_sprintf(cache->shpool->log_ctx, " in waf_rdns_cache zone \"%V\"%Z",
                &shm_zone->shm.name);

    /* a full slab is expected and handled by LRU eviction: no log noise */
    cache->shpool->log_nomem = 0;

    return NGX_OK;
}


/*
 * Does host end in one of the suffixes on a label boundary? host and the
 * suffixes are both lower-case without a leading / trailing dot, so
 * "googlebot.com" matches googlebot.com and *.googlebot.com but not
 * evil-googlebot.com.
 */
static ngx_uint_t
ngx_http_heavybag_rdns_suffix_match(ngx_array_t *suffixes, ngx_str_t *host)
{
    size_t      off;
    ngx_str_t  *s;
    ngx_uint_t  i;

    if (suffixes == NULL || host->len == 0) {
        return 0;
    }

    s = suffixes->elts;

    for (i = 0; i < suffixes->nelts; i++) {

        if (host->len < s[i].len) {
            continue;
        }

        off = host->len - s[i].len;

        if (off != 0 && host->data[off - 1] != '.') {
            continue;
        }

        if (ngx_memcmp(host->data + off, s[i].data, s[i].len) == 0) {
            return 1;
        }
    }

    return 0;
}


/*
 * Normalize the PTR answer into job->host (request pool): lower-case,
 * trailing dot(s) stripped. A name with a byte outside [a-z0-9._-], an empty
 * label or an over-long name is rejected (host left empty -> NEGATIVE): it
 * cannot be a crawler hostname, and it never reaches a log line raw.
 */
static void
ngx_http_heavybag_rdns_host_set(ngx_http_heavybag_rdns_job_t *job,
    ngx_str_t *name)
{
    u_char  *p, c;
    size_t   len, i;

    job->host.len = 0;

    len = name->len;
    while (len > 0 && name->data[len - 1] == '.') {
        len--;
    }

    if (len == 0 || len > HEAVYBAG_RDNS_HOST_MAX || name->data[0] == '.') {
        return;
    }

    p = ngx_pnalloc(job->r->pool, len);
    if (p == NULL) {
        return;
    }

    for (i = 0; i < len; i++) {
        c = ngx_tolower(name->data[i]);

        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
              || c == '-' || c == '_' || c == '.')
            || (c == '.' && p[i - 1] == '.'))
        {
            return;
        }

        p[i] = c;
    }

    job->host.data = p;
    job->host.len = len;
}


/* give back the job's pending-cap slot (idempotent) */
static void
ngx_http_heavybag_rdns_release(ngx_http_heavybag_rdns_job_t *job)
{
    if (job->inflight) {
        ngx_http_heavybag_rdns_pending--;
        job->inflight = 0;
    }
}


/*
 * Cancel the job's outstanding resolver ctx, if any, and release its slot.
 * Idempotent: job->rctx is cleared before anything else can run, and every
 * other path that ends a resolver ctx (the handlers, a failed
 * ngx_resolve_addr/name) clears it as well, so no resolver ctx is ever
 * passed to ngx_resolve_*_done twice.
 */
static void
ngx_http_heavybag_rdns_cancel(ngx_http_heavybag_rdns_job_t *job)
{
    ngx_resolver_ctx_t  *rctx;

    rctx = job->rctx;

    if (rctx != NULL) {
        job->rctx = NULL;

        if (job->rctx_addr) {
            ngx_resolve_addr_done(rctx);

        } else {
            ngx_resolve_name_done(rctx);
        }
    }

    ngx_http_heavybag_rdns_release(job);
}


/*
 * The write handler of a request parked on an FCrDNS lookup: does nothing
 * (like ngx_http_request_empty_handler), but being OUR function it marks the
 * request as still suspended by this module -- see ngx_http_heavybag_rdns_owned.
 */
static void
ngx_http_heavybag_rdns_parked(ngx_http_request_t *r)
{
    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "heavybag: rdns parked write event");
}


/*
 * May a resolver answer for `job` act on its request? Only when the request
 * is still exactly where this job suspended it: the module ctx is the one
 * that started the job (an internal redirect replaces it by NULL or a fresh
 * ctx), that ctx still points at this job in the PENDING state, and the
 * request is still parked by us -- or the answer is arriving synchronously,
 * from inside this job's own ngx_resolve_addr/name call. Anything else is an
 * orphaned job: the request has moved on (and may be in another content
 * handler), so the answer is dropped without touching the request.
 */
static ngx_uint_t
ngx_http_heavybag_rdns_owned(ngx_http_heavybag_rdns_job_t *job)
{
    ngx_http_request_t       *r;
    ngx_http_heavybag_ctx_t  *ctx;

    r = job->r;
    ctx = ngx_http_get_module_ctx(r, ngx_http_heavybag_module);

    return ctx != NULL
           && ctx == job->ctx
           && ctx->rdns_job == job
           && ctx->rdns_state == HEAVYBAG_RDNS_STATE_PENDING
           && (job->sync
               || r->write_event_handler == ngx_http_heavybag_rdns_parked);
}


/*
 * An owned lookup reached its outcome: latch it in the ctx, release the
 * pending slot, write the cache and bump the outcome counter. Never resumes
 * the request -- that is the async caller's job (ngx_http_heavybag_rdns_wake).
 */
static void
ngx_http_heavybag_rdns_finish(ngx_http_heavybag_rdns_job_t *job,
    ngx_uint_t status)
{
    ngx_http_request_t             *r;
    ngx_http_heavybag_ctx_t        *ctx;
    ngx_http_heavybag_stat_shm_t   *sh;
    ngx_http_heavybag_main_conf_t  *wmcf;

    r = job->r;
    ctx = job->ctx;

    ctx->rdns_state = HEAVYBAG_RDNS_STATE_DONE;
    ctx->rdns_verified = (status == HEAVYBAG_RDNS_CONFIRMED);
    ctx->rdns_job = NULL;

    ngx_http_heavybag_rdns_release(job);

    wmcf = ngx_http_get_module_main_conf(r, ngx_http_heavybag_module);

    if (wmcf->rdns_zone != NULL) {
        ngx_http_heavybag_rdns_cache_put(wmcf->rdns_zone->data, &job->sa,
                                         &job->host, status);
    }

    sh = ngx_http_heavybag_rdns_stat(r);
    if (sh != NULL) {
        (void) ngx_atomic_fetch_add(ctx->rdns_verified ? &sh->http_rdns_verified
                                                       : &sh->http_rdns_failed, 1);
    }

    ngx_log_debug3(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "heavybag: rdns done: status %ui host \"%V\" verified %ui",
                   status, &job->host, (ngx_uint_t) ctx->rdns_verified);
}


/* resume a request suspended in PREACCESS (the phase handler re-runs) */
static void
ngx_http_heavybag_rdns_wake(ngx_http_request_t *r)
{
    ngx_connection_t  *c;

    c = r->connection;

    ngx_http_set_log_request(c->log, r);

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0, "heavybag: rdns resume");

    r->read_event_handler = ngx_http_block_reading;
    r->write_event_handler = ngx_http_core_run_phases;

    ngx_http_core_run_phases(r);
    ngx_http_run_posted_requests(c);
}


/*
 * Request pool cleanup (one per job): the request died with this job's
 * lookup outstanding -- client gone, or the job was orphaned by an internal
 * redirect and the request ended before the resolver answered. Cancel the
 * resolver ctx so its handler can never run against the freed request, and
 * give back the pending slot. Pool cleanups run before the pool memory is
 * released, so the job (and the sockaddr the resolver ctx points at) is
 * still valid here.
 */
static void
ngx_http_heavybag_rdns_cleanup(void *data)
{
    ngx_http_heavybag_rdns_job_t  *job = data;

    ngx_http_heavybag_rdns_cancel(job);
}


/* PTR answer: suffix check, then chain the forward A/AAAA lookup */
static void
ngx_http_heavybag_rdns_ptr_handler(ngx_resolver_ctx_t *rctx)
{
    ngx_int_t                      state;
    ngx_uint_t                     async;
    ngx_msec_int_t                 left;
    ngx_resolver_ctx_t            *fctx;
    ngx_http_request_t            *r;
    ngx_http_heavybag_ctx_t       *ctx;
    ngx_http_core_loc_conf_t      *clcf;
    ngx_http_heavybag_loc_conf_t  *wlcf;
    ngx_http_heavybag_rdns_job_t  *job;

    job = rctx->data;
    r = job->r;
    state = rctx->state;

    if (!ngx_http_heavybag_rdns_owned(job)) {
        /* orphaned (internal redirect while pending): drop the answer, never
         * touch the request's (NULL / foreign) ctx or its phases */
        job->rctx = NULL;
        ngx_resolve_addr_done(rctx);
        ngx_http_heavybag_rdns_release(job);

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "heavybag: rdns PTR answer for an orphaned lookup dropped");
        return;
    }

    ctx = job->ctx;
    async = !job->sync;

    if (state == NGX_OK) {
        /* rctx->name is resolver memory, freed by ngx_resolve_addr_done */
        ngx_http_heavybag_rdns_host_set(job, &rctx->name);
    }

    job->rctx = NULL;
    ngx_resolve_addr_done(rctx);

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "heavybag: rdns PTR state %i host \"%V\"",
                   state, &job->host);

    if (state != NGX_OK) {
        ngx_http_heavybag_rdns_finish(job,
            (state == NGX_RESOLVE_NXDOMAIN) ? HEAVYBAG_RDNS_NEGATIVE
                                            : HEAVYBAG_RDNS_ERROR);
        goto wake;
    }

    if (job->host.len == 0) {
        ngx_http_heavybag_rdns_finish(job, HEAVYBAG_RDNS_NEGATIVE);
        goto wake;
    }

    wlcf = ngx_http_get_module_loc_conf(r, ngx_http_heavybag_module);

    if (!ngx_http_heavybag_rdns_suffix_match(wlcf->rdns_suffixes[job->class],
                                             &job->host))
    {
        ngx_http_heavybag_rdns_finish(job, HEAVYBAG_RDNS_UNCONFIRMED);
        goto wake;
    }

    /*
     * One overall deadline for the whole verification: the forward lookup
     * only gets what the PTR step left of resolver_timeout, so the request is
     * never suspended longer than one resolver_timeout. Nothing left -> fail
     * closed (never hand the resolver timeout 0: that means "no timeout").
     */
    left = (ngx_msec_int_t) (job->deadline - ngx_current_msec);

    if (left <= 0) {
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "heavybag: rdns deadline reached before the forward lookup");
        ngx_http_heavybag_rdns_finish(job, HEAVYBAG_RDNS_ERROR);
        goto wake;
    }

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_core_module);

    fctx = ngx_resolve_start(clcf->resolver, NULL);
    if (fctx == NULL || fctx == NGX_NO_RESOLVER) {
        ngx_http_heavybag_rdns_finish(job, HEAVYBAG_RDNS_ERROR);
        goto wake;
    }

    fctx->name = job->host;
    fctx->handler = ngx_http_heavybag_rdns_name_handler;
    fctx->data = job;
    fctx->timeout = (ngx_msec_t) left;

    job->rctx = fctx;
    job->rctx_addr = 0;

    job->sync = 1;

    if (ngx_resolve_name(fctx) != NGX_OK) {
        /* the resolver freed fctx itself */
        job->rctx = NULL;
        ngx_http_heavybag_rdns_finish(job, HEAVYBAG_RDNS_ERROR);
    }

    job->sync = !async;

wake:

    /* last statement: the resumed phases may finalize and free the request */
    if (async && ctx->rdns_state == HEAVYBAG_RDNS_STATE_DONE) {
        ngx_http_heavybag_rdns_wake(r);
    }
}


/* forward A/AAAA answer: the client address must be among them */
static void
ngx_http_heavybag_rdns_name_handler(ngx_resolver_ctx_t *rctx)
{
    u_char                         text[NGX_SOCKADDR_STRLEN];
    ngx_str_t                      addr;
    ngx_int_t                      state;
    ngx_uint_t                     i, async, match, status;
    ngx_http_request_t            *r;
    ngx_http_heavybag_rdns_job_t  *job;

    job = rctx->data;
    r = job->r;

    if (!ngx_http_heavybag_rdns_owned(job)) {
        job->rctx = NULL;
        ngx_resolve_name_done(rctx);
        ngx_http_heavybag_rdns_release(job);

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "heavybag: rdns forward answer for an orphaned lookup "
                       "dropped");
        return;
    }

    async = !job->sync;

    state = rctx->state;
    match = 0;

    if (state == NGX_OK) {
        for (i = 0; i < rctx->naddrs; i++) {
            if (ngx_cmp_sockaddr(rctx->addrs[i].sockaddr, rctx->addrs[i].socklen,
                                 &job->sa.sockaddr, job->socklen, 0)
                == NGX_OK)
            {
                match = 1;
                break;
            }
        }
    }

    job->rctx = NULL;
    ngx_resolve_name_done(rctx);

    if (match) {
        status = HEAVYBAG_RDNS_CONFIRMED;

    } else if (state == NGX_OK || state == NGX_RESOLVE_NXDOMAIN) {
        status = HEAVYBAG_RDNS_NEGATIVE;

        /* PTR matched a crawler suffix but the name does not map back to the
         * client: the classic spoofed-PTR signature */
        addr.data = text;
        addr.len = ngx_sock_ntop(&job->sa.sockaddr, job->socklen,
                                 text, NGX_SOCKADDR_STRLEN, 0);

        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "heavybag: rdns forward-confirm failed: %V has PTR "
                      "\"%V\" but its A/AAAA does not contain that address",
                      &addr, &job->host);

    } else {
        status = HEAVYBAG_RDNS_ERROR;
    }

    ngx_http_heavybag_rdns_finish(job, status);

    if (async) {
        ngx_http_heavybag_rdns_wake(r);
    }
}


/*
 * Verify the client by FCrDNS for class ctx->ua. NGX_OK = verified (lift),
 * NGX_DECLINED = not verified (the geo verdict stands), NGX_AGAIN = lookup
 * started, request suspended (return NGX_AGAIN from the phase handler),
 * NGX_HTTP_INTERNAL_SERVER_ERROR = could not arm the read event.
 *
 * A DONE ctx (the resumed pass) answers from the latch and never re-resolves.
 */
static ngx_int_t
ngx_http_heavybag_rdns_verify(ngx_http_request_t *r,
    ngx_http_heavybag_loc_conf_t *wlcf, ngx_http_heavybag_ctx_t *ctx,
    struct sockaddr *sa)
{
    socklen_t                        socklen;
    ngx_str_t                        host;
    ngx_uint_t                       status, verified;
    ngx_array_t                     *suffixes;
    ngx_sockaddr_t                   nsa;
    ngx_pool_cleanup_t              *cln;
    ngx_resolver_ctx_t              *rctx;
    ngx_http_core_loc_conf_t        *clcf;
    ngx_http_heavybag_rdns_job_t    *job;
    ngx_http_heavybag_stat_shm_t    *sh;
    ngx_http_heavybag_main_conf_t   *wmcf;
    ngx_http_heavybag_rdns_cache_t  *cache;

    if (ctx->rdns_state == HEAVYBAG_RDNS_STATE_DONE) {
        return ctx->rdns_verified ? NGX_OK : NGX_DECLINED;
    }

    if (ctx->rdns_state == HEAVYBAG_RDNS_STATE_PENDING) {
        return NGX_AGAIN;   /* defensive: PREACCESS returns before this */
    }

    wmcf = ngx_http_get_module_main_conf(r, ngx_http_heavybag_module);

    /* config-time guarantee (merge emerg); defensive fail-closed otherwise */
    if (wmcf->rdns_zone == NULL
        || ngx_http_heavybag_rdns_set_addr(&nsa, &socklen, sa) != NGX_OK)
    {
        return NGX_DECLINED;
    }

    cache = wmcf->rdns_zone->data;
    suffixes = wlcf->rdns_suffixes[ctx->ua];
    sh = ngx_http_heavybag_rdns_stat(r);

    status = ngx_http_heavybag_rdns_cache_get(cache, &nsa, r->pool, &host);

    if (status != 0
        && !(status == HEAVYBAG_RDNS_UNCONFIRMED
             && ngx_http_heavybag_rdns_suffix_match(suffixes, &host)))
    {
        verified = (status == HEAVYBAG_RDNS_CONFIRMED
                    && ngx_http_heavybag_rdns_suffix_match(suffixes, &host));

        ctx->rdns_state = HEAVYBAG_RDNS_STATE_DONE;
        ctx->rdns_verified = verified;

        if (sh != NULL) {
            (void) ngx_atomic_fetch_add(&sh->http_rdns_cache_hits, 1);
        }

        ngx_log_debug3(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "heavybag: rdns cache hit: status %ui host \"%V\" "
                       "verified %ui", status, &host, verified);

        return verified ? NGX_OK : NGX_DECLINED;
    }

    /* miss (or an UNCONFIRMED entry this class's suffixes do match) */

    if (ngx_http_heavybag_rdns_pending >= HEAVYBAG_RDNS_MAX_PENDING) {
        ctx->rdns_state = HEAVYBAG_RDNS_STATE_DONE;
        ctx->rdns_verified = 0;

        if (sh != NULL) {
            (void) ngx_atomic_fetch_add(&sh->http_rdns_failed, 1);
        }

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "heavybag: rdns pending cap reached, not verified");

        return NGX_DECLINED;
    }

    /* the job and its pool cleanup exist before any resolver ctx does */
    job = ngx_pcalloc(r->pool, sizeof(ngx_http_heavybag_rdns_job_t));
    if (job == NULL) {
        return NGX_DECLINED;
    }

    cln = ngx_pool_cleanup_add(r->pool, 0);
    if (cln == NULL) {
        return NGX_DECLINED;
    }

    cln->handler = ngx_http_heavybag_rdns_cleanup;
    cln->data = job;

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_core_module);

    rctx = ngx_resolve_start(clcf->resolver, NULL);

    if (rctx == NGX_NO_RESOLVER) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "heavybag: waf_verified_bot_rdns without a resolver");
        return NGX_DECLINED;
    }

    if (rctx == NULL) {
        return NGX_DECLINED;
    }

    job->r = r;
    job->ctx = ctx;
    job->class = ctx->ua;
    job->sa = nsa;
    job->socklen = socklen;
    job->deadline = ngx_current_msec + clcf->resolver_timeout;

    rctx->addr.sockaddr = &job->sa.sockaddr;
    rctx->addr.socklen = job->socklen;
    rctx->handler = ngx_http_heavybag_rdns_ptr_handler;
    rctx->data = job;
    rctx->timeout = clcf->resolver_timeout;

    job->rctx = rctx;
    job->rctx_addr = 1;

    ctx->rdns_job = job;
    ctx->rdns_state = HEAVYBAG_RDNS_STATE_PENDING;

    ngx_http_heavybag_rdns_pending++;
    job->inflight = 1;

    if (sh != NULL) {
        (void) ngx_atomic_fetch_add(&sh->http_rdns_lookups, 1);
    }

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "heavybag: rdns PTR lookup started");

    job->sync = 1;

    if (ngx_resolve_addr(rctx) != NGX_OK) {
        /*
         * The resolver is done with rctx: every NGX_ERROR path frees it
         * except one -- a coalesced query (rn->waiting) whose timer-event
         * allocation fails (ngx_resolver.c, ngx_resolve_addr: "if
         * (rn->waiting) { if (ngx_resolver_set_timeout(r, ctx) != NGX_OK)
         * return NGX_ERROR;"), which returns with rctx neither freed nor
         * queued. The two cannot be told apart from here and freeing it
         * ourselves would double-free on every other path, so that
         * allocation-failure case is an accepted leak of one resolver ctx
         * (it is unreachable by the resolver and never calls back).
         */
        job->rctx = NULL;
        ngx_http_heavybag_rdns_finish(job, HEAVYBAG_RDNS_ERROR);
    }

    job->sync = 0;

    if (ctx->rdns_state == HEAVYBAG_RDNS_STATE_DONE) {
        /* answered synchronously from the resolver's own cache */
        return ctx->rdns_verified ? NGX_OK : NGX_DECLINED;
    }

    /* suspend: watch for a client abort while the lookup runs */
    if (r->connection->read->ready) {
        ngx_post_event(r->connection->read, &ngx_posted_events);

    } else if (ngx_handle_read_event(r->connection->read, 0) != NGX_OK) {
        /* the request is about to be finalized with 500: the lookup must
         * not call back into it -- cancel it and leave a terminal state */
        ngx_http_heavybag_rdns_cancel(job);
        ctx->rdns_job = NULL;
        ctx->rdns_state = HEAVYBAG_RDNS_STATE_DONE;
        ctx->rdns_verified = 0;

        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    r->read_event_handler = ngx_http_test_reading;
    r->write_event_handler = ngx_http_heavybag_rdns_parked;

    return NGX_AGAIN;
}


/*
 * PREACCESS phase. Order is cheap -> expensive: IP reputation
 * (blocklist/geo/flags) -> bot heuristics (string match) -> scanner regex.
 * Subrequests and internal redirects are never re-scanned.
 */
static ngx_int_t
ngx_http_heavybag_preaccess_handler(ngx_http_request_t *r)
{
    ngx_int_t                   rc, vrc;
    ngx_str_t                   reason;
    uint16_t                    cc16, matched;
    ngx_uint_t                  idx, k, ua_done, lifted, resumed;
    struct sockaddr            *sa;
    ngx_http_heavybag_ctx_t         *ctx;
    ngx_http_heavybag_verdict_t      verdict;
    ngx_http_heavybag_stat_shm_t    *sh;
    ngx_http_heavybag_loc_conf_t    *wlcf;
    ngx_http_heavybag_srv_conf_t    *wscf;
    ngx_http_heavybag_main_conf_t   *wmcf;
    ngx_http_heavybag_stat_vhost_t  *v;
    ngx_http_heavybag_rate_rule_t   *rate_rule;

    if (r != r->main) {
        return NGX_DECLINED;
    }

    wlcf = ngx_http_get_module_loc_conf(r, ngx_http_heavybag_module);

    if (wlcf->mode == HEAVYBAG_MODE_OFF) {
        return NGX_DECLINED;
    }

    ctx = ngx_http_heavybag_get_ctx(r);
    if (ctx == NULL) {
        return NGX_ERROR;
    }

    /*
     * FCrDNS suspend / resume latch (waf_verified_bot_rdns). PENDING: a lookup
     * is in flight and nothing may run (defensive -- the write handler is the
     * empty handler while suspended). DONE at ENTRY: this is the pass resumed
     * by the resolver handler; the earlier pass already counted the request,
     * so the per-request counters below are skipped, and the verified-bot
     * stage answers from the latched result instead of re-resolving. Every
     * stage before that one is pure and deterministic, so re-running it is
     * safe. ctx is zeroed on an internal redirect, which therefore starts at
     * NONE (and is served by the shared rdns cache); a lookup still running
     * for the pre-redirect ctx is orphaned and its answer dropped without
     * touching the request (ngx_http_heavybag_rdns_owned).
     */
    if (ctx->rdns_state == HEAVYBAG_RDNS_STATE_PENDING) {
        return NGX_AGAIN;
    }

    resumed = (ctx->rdns_state == HEAVYBAG_RDNS_STATE_DONE);

    /* resolve the shared counters + this vhost's slot (slot 0 fallback) */
    wmcf = ngx_http_get_module_main_conf(r, ngx_http_heavybag_module);
    wscf = ngx_http_get_module_srv_conf(r, ngx_http_heavybag_module);
    idx = (wscf->stat_index < wmcf->nvhosts) ? wscf->stat_index : 0;

    /*
     * Count once per client request: an internal redirect (error_page/try_files/
     * X-Accel/rewrite-last) re-enters PREACCESS on the SAME main request with
     * r->internal == 1. Leaving sh NULL on those hops skips every direct counter
     * bump below (each is guarded by sh != NULL) without touching the security
     * decision, which does not depend on sh. finalize_decision applies the same
     * r->internal gate to the block / would-block counters. (observability-02)
     */
    sh = (r->internal == 0 && wmcf->stat_zone != NULL)
         ? wmcf->stat_zone->data : NULL;

    /* count this request once, before any verdict is reached (not again on
     * the pass resumed after an rDNS lookup) */
    if (sh != NULL && !resumed) {
        (void) ngx_atomic_fetch_add(&sh->http_requests_total, 1);
        if (idx < sh->nvhosts) {
            v = ngx_http_heavybag_stat_vhost(sh, idx);
            (void) ngx_atomic_fetch_add(&v->requests, 1);
        }
    }

    sa = ngx_http_heavybag_client_sa(r, wlcf, ctx);
    ua_done = 0;   /* set once this handler has run ua_classify */

    rc = ngx_http_heavybag_reputation_check(&wlcf->rep, sa, &reason, &verdict);

    /*
     * Cache the single geo lookup result so $waf_country needs no second one
     * and the per-country counter can be bumped. cc16==0 ({0,0} country, i.e.
     * no geo / no record) makes cc_bump a no-op.
     */
    if (verdict.geo_valid) {
        ctx->country[0] = verdict.country[0];
        ctx->country[1] = verdict.country[1];
        ctx->geo_done = 1;
        ctx->asn = verdict.asn;
        ctx->asn_done = 1;
    }
    cc16 = (uint16_t) ((verdict.country[0] << 8) | verdict.country[1]);

    /*
     * Verified-crawler geo-whitelist bypass (waf_geo_whitelist_verified_bot).
     * Lifts ONLY the GEO_WHITELIST 404: reputation_check() returns it after the
     * allowlist / blocklist / flag / ASN / flag_cc steps, so every explicit deny
     * has already had its say, and nothing is skipped downstream -- the request
     * continues through method / rate / spoof / bot_block / fake-bot / scanner /
     * signature stages exactly like a whitelisted-country request, and any later
     * block verdict overrides the reason. Matching is class-level: a "Googlebot"
     * UA from a Bing range passes when both live in the same class's list.
     *
     * A no-record miss (cc16 == 0) is not lifted when `waf_flag_block unknown`
     * is set: reputation_check() returns the whitelist verdict before that
     * token is consulted, so lifting it would silently drop the operator's
     * "deny unresolvable sources" policy.
     *
     * reputation_check() is shared with the stream / mail heads and stays
     * untouched; the reason swap happens here on the HTTP side only. The class
     * guard stays to the LEFT of the array index (REGULAR / EMPTY are >=
     * HEAVYBAG_UA_LIST_MAX), same as the fake-bot stage below.
     *
     * The UA is classified here with THIS location's lists (not trusted from
     * ctx->classified, which an earlier-phase $waf_type read may have set under
     * a different -- e.g. server-level -- loc conf), and ua_done keeps the
     * classify stage below from running it a second time.
     */
    if (wlcf->geo_whitelist_verified_bot
        && rc == NGX_HTTP_NOT_FOUND
        && verdict.reason == HEAVYBAG_REASON_GEO_WHITELIST
        && !(cc16 == 0 && wlcf->rep.flag_block_unknown))
    {
        ngx_http_heavybag_ua_classify(r, wlcf, ctx);
        ua_done = 1;

        lifted = 0;

        if (ctx->ua == HEAVYBAG_UA_CRAWLER || ctx->ua == HEAVYBAG_UA_AI_CRAWLER) {

            lifted = (wlcf->verified_bot_cidrs[ctx->ua] != NULL
                      && ngx_cidr_match(sa, wlcf->verified_bot_cidrs[ctx->ua])
                         == NGX_OK);

            /*
             * FCrDNS fallback (waf_verified_bot_rdns) when the CIDR check
             * fails or the class has no list. A cache miss suspends the
             * request (NGX_AGAIN) until the resolver answers; the resumed
             * pass lands here again with the latched result. Not verified,
             * timed out or failed -> the 404 stands (never fails open).
             */
            if (!lifted && wlcf->rdns_suffixes[ctx->ua] != NULL) {
                vrc = ngx_http_heavybag_rdns_verify(r, wlcf, ctx, sa);

                if (vrc == NGX_AGAIN || vrc == NGX_HTTP_INTERNAL_SERVER_ERROR) {
                    return vrc;
                }

                lifted = (vrc == NGX_OK);
            }
        }

        if (lifted) {
            rc = NGX_DECLINED;
            verdict.reason = HEAVYBAG_REASON_VERIFIED_BOT;

            ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "heavybag: geo whitelist lifted for verified %V%s",
                           &ngx_http_heavybag_type_str[ctx->ua],
                           (ctx->rdns_state == HEAVYBAG_RDNS_STATE_DONE)
                           ? " (rdns)" : "");

            if (sh != NULL) {
                (void) ngx_atomic_fetch_add(&sh->http_verified_bot_geo_bypass, 1);
            }
        }
    }

    if (rc != NGX_DECLINED) {
        if (ngx_http_heavybag_finalize_decision(r, ctx, wlcf, verdict.reason,
                                                rc, cc16) == NGX_DECLINED)
        {
            return NGX_DECLINED;   /* detect: would-block recorded, allow */
        }

        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "heavybag: reputation block (%V)", &reason);

        /* per-flag breakdown only for a network-flag verdict */
        if (sh != NULL && verdict.reason == HEAVYBAG_REASON_FLAG) {
            matched = verdict.flags & wlcf->rep.flag_mask;
            for (k = 0; k < HEAVYBAG_FLAG_SLOTS; k++) {
                if (matched & heavybag_flag_bits[k]) {
                    (void) ngx_atomic_fetch_add(&sh->flag_blocked[k], 1);
                }
            }
        }

        return rc;
    }

    /*
     * Allowlist full-scope bypass: a waf_allowlist CIDR hit returns DECLINED
     * with reason ALLOWLIST. With waf_allowlist_scope full (the default) a
     * trusted IP skips EVERY later stage (method / rate / UA / fake-bot /
     * scanner / signature / spoof) and is accounted as allowed straight away
     * ("trusted == trusted"); this also keeps an allowlisted, geo-less IP out of
     * the default rate bucket (lifecycle-v01). With scope reputation only the
     * reputation stage was exempted and the request flows on through the rest.
     */
    if (verdict.reason == HEAVYBAG_REASON_ALLOWLIST
        && wlcf->allowlist_scope == HEAVYBAG_ALLOWLIST_FULL)
    {
        goto allowed;
    }

    /*
     * Method filter -- whitelist wins, then blacklist narrows. Both routed
     * through the detect-aware finalizer, so detect mode records
     * would_block[method] and lets the request through. A non-whitelisted or
     * explicitly-denied method is hidden with a 404 (the policy is opaque to
     * the client, like scanner blocks).
     */
    if (wlcf->method_allow_set && !ngx_http_heavybag_method_allowed(wlcf, r)) {
        if (ngx_http_heavybag_finalize_decision(r, ctx, wlcf,
                HEAVYBAG_REASON_METHOD, NGX_HTTP_NOT_FOUND, cc16)
            == NGX_DECLINED)
        {
            return NGX_DECLINED;
        }
        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "heavybag: method \"%V\" not allowed", &r->method_name);
        return NGX_HTTP_NOT_FOUND;
    }

    if (wlcf->method_deny_set && ngx_http_heavybag_method_denied(wlcf, r)) {
        if (ngx_http_heavybag_finalize_decision(r, ctx, wlcf,
                HEAVYBAG_REASON_METHOD, NGX_HTTP_NOT_FOUND, cc16)
            == NGX_DECLINED)
        {
            return NGX_DECLINED;
        }
        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "heavybag: method \"%V\" denied", &r->method_name);
        return NGX_HTTP_NOT_FOUND;
    }

    /*
     * Per-IP rate limit (token bucket). The rule is selected by reputation
     * (for_geo); a NULL rule means no limit applies to this client. The
     * backing zone is on the main conf (HTTP-owned, shared with the stream
     * head). NGX_BUSY -> 429, funnelled through the detect-aware finalizer
     * like every other block point, which owns the per-country bump too.
     */
    if (wlcf->rate_rules != NULL) {
        rate_rule = ngx_http_heavybag_rate_rule_select(wlcf->rate_rules, &verdict);
        if (rate_rule != NULL
            && ngx_http_heavybag_rate_check(
                   (wmcf->rate_zone != NULL) ? wmcf->rate_zone->data : NULL,
                   sa, rate_rule->rate_num_fp, rate_rule->period_ms,
                   rate_rule->burst_fp)
               == NGX_BUSY)
        {
            if (ngx_http_heavybag_finalize_decision(r, ctx, wlcf,
                    HEAVYBAG_REASON_RATE_LIMIT, NGX_HTTP_TOO_MANY_REQUESTS,
                    cc16) == NGX_DECLINED)
            {
                return NGX_DECLINED;   /* detect: would-block recorded, allow */
            }

            ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                          "heavybag: rate limit exceeded");

            return NGX_HTTP_TOO_MANY_REQUESTS;
        }
    }

    /*
     * Classify the UA into ctx->ua ($waf_type) unconditionally; blocking is
     * a separate policy. With bot_block on, only the unambiguously-hostile
     * outcomes (scanner tools, missing UA) are dropped -- crawler/ai-crawler/
     * bot stay flag-only for the operator to act on via $waf_type.
     * Skipped only when the verified-crawler geo bypass above already ran it
     * with this same wlcf (ua_classify has no internal idempotence latch).
     * Deliberately NOT keyed on ctx->classified: an earlier-phase $waf_type
     * read may have classified under another loc conf, and this stage has
     * always re-classified with the PREACCESS location's lists.
     */
    if (!ua_done) {
        ngx_http_heavybag_ua_classify(r, wlcf, ctx);
    }

    /* UA distribution over every reputation-passed (classified) request */
    if (sh != NULL && (ngx_uint_t) ctx->ua < HEAVYBAG_UA_MAX) {
        (void) ngx_atomic_fetch_add(&sh->http_ua[ctx->ua], 1);
    }

    /*
     * Descriptive-UA category distribution + spoof rate. Only computed when the
     * status zone is live: the parse + spoof eval are otherwise lazy (run on
     * first $waf_ua_* access), so a deployment using neither the variables nor
     * waf_status keeps paying nothing here. Counted once per client request:
     * sh is forced NULL on every internal-redirect hop (see the sh resolution
     * above), so these bumps are skipped there exactly like every other
     * sh-gated counter. (observability-02)
     */
    if (sh != NULL) {
        /* spoof_eval runs the descriptive parse itself, setting ctx->ua_category */
        ngx_http_heavybag_ua_spoof_eval(r, wlcf, ctx);   /* sets ctx->is_spoofed */

        if ((ngx_uint_t) ctx->ua_category < HEAVYBAG_CAT_MAX) {
            (void) ngx_atomic_fetch_add(&sh->http_ua_cat[ctx->ua_category], 1);
        }
        if (ctx->is_spoofed) {
            (void) ngx_atomic_fetch_add(&sh->http_ua_spoofed, 1);
        }
    }

    /*
     * UA<->TLS spoof enforcement (waf_spoof_block). ctx->is_spoofed is the
     * JA4-vs-UA mismatch verdict; until now it only fed a counter and the
     * $waf_ua_is_spoofed variable (observability-only). With waf_spoof_block on
     * it becomes a real 403 block, funnelled through the detect-aware finalizer
     * like every other stage. spoof_eval is lazy/idempotent (spoof_evaluated),
     * so this re-call is free when the counter block above already ran; it also
     * covers the no-status-zone case (sh == NULL) where that block is skipped.
     * Placed after reputation so waf_allowlist (full scope) bypasses it.
     */
    if (wlcf->spoof_block) {
        ngx_http_heavybag_ua_spoof_eval(r, wlcf, ctx);   /* sets ctx->is_spoofed */

        if (ctx->is_spoofed) {
            if (ngx_http_heavybag_finalize_decision(r, ctx, wlcf,
                    HEAVYBAG_REASON_SPOOF, NGX_HTTP_FORBIDDEN, cc16)
                == NGX_DECLINED)
            {
                return NGX_DECLINED;   /* detect: would-block recorded, allow */
            }

            ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                          "heavybag: UA/TLS fingerprint spoof blocked");

            return NGX_HTTP_FORBIDDEN;
        }
    }

    if (wlcf->bot_block
        && (ctx->ua == HEAVYBAG_UA_SCANNER || ctx->ua == HEAVYBAG_UA_EMPTY))
    {
        if (ngx_http_heavybag_finalize_decision(r, ctx, wlcf,
                (ctx->ua == HEAVYBAG_UA_SCANNER) ? HEAVYBAG_REASON_SCANNER_UA
                                            : HEAVYBAG_REASON_EMPTY_UA,
                NGX_HTTP_NOT_FOUND, cc16) == NGX_DECLINED)
        {
            return NGX_DECLINED;   /* detect: would-block recorded, allow */
        }

        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "heavybag: %V user-agent blocked",
                      &ngx_http_heavybag_type_str[ctx->ua]);

        return NGX_HTTP_NOT_FOUND;
    }

    /*
     * Fake-bot: a request claiming to be a crawler whose canonical client IP is
     * outside the published range for that class. The class guard MUST stay to
     * the LEFT of the array index -- REGULAR/EMPTY are >= HEAVYBAG_UA_LIST_MAX and
     * would read past verified_bot_cidrs[]; a NULL slot (class unconfigured, or
     * an empty list -- cidr_add leaves the array NULL on zero entries) is
     * silently skipped, never treated as a block-all allowlist.
     */
    if (wlcf->fake_bot_block
        && (ctx->ua == HEAVYBAG_UA_CRAWLER || ctx->ua == HEAVYBAG_UA_AI_CRAWLER)
        && wlcf->verified_bot_cidrs[ctx->ua] != NULL
        && ngx_cidr_match(sa, wlcf->verified_bot_cidrs[ctx->ua]) != NGX_OK)
    {
        if (ngx_http_heavybag_finalize_decision(r, ctx, wlcf,
                HEAVYBAG_REASON_FAKE_BOT, NGX_HTTP_FORBIDDEN, cc16)
            == NGX_DECLINED)
        {
            return NGX_DECLINED;   /* detect: would-block recorded, allow */
        }

        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "heavybag: fake-bot blocked (%V claimed, IP out of range)",
                      &ngx_http_heavybag_type_str[ctx->ua]);

        return NGX_HTTP_FORBIDDEN;
    }

    rc = ngx_http_heavybag_scanner_lookup(wlcf->scanner_re, &r->uri);
    if (rc != NGX_DECLINED) {
        if (ngx_http_heavybag_finalize_decision(r, ctx, wlcf,
                HEAVYBAG_REASON_SCANNER_PATH, rc, cc16) == NGX_DECLINED)
        {
            return NGX_DECLINED;   /* detect: would-block recorded, allow */
        }

        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "heavybag: scanner path \"%V\" blocked (%i)", &r->uri, rc);

        if (sh != NULL) {
            switch (rc) {
            case NGX_HTTP_NOT_FOUND:
                (void) ngx_atomic_fetch_add(
                    &sh->http_scanner_path[HEAVYBAG_ACTION_404], 1);
                break;
            case NGX_HTTP_FORBIDDEN:
                (void) ngx_atomic_fetch_add(
                    &sh->http_scanner_path[HEAVYBAG_ACTION_403], 1);
                break;
            case NGX_HTTP_CLOSE:
                (void) ngx_atomic_fetch_add(
                    &sh->http_scanner_path[HEAVYBAG_ACTION_444], 1);
                break;
            default:
                break;
            }
        }

        return rc;
    }

    /*
     * Request-field signatures (args -> cookie -> referer). Same action-
     * bucketed machinery as the scanner path; the matched value is %-decoded
     * first so patterns see the same bytes as the decoded r->uri. First hit
     * wins and stops the chain. The per-reason counter is bumped inside
     * finalize_decision (http_blocked[HEAVYBAG_REASON_*]); there is no extra
     * action-split counter for these subjects.
     */
    rc = ngx_http_heavybag_sig_lookup_decoded(r, wlcf->sig_re[HEAVYBAG_SIG_ARGS],
                                         &r->args);
    if (rc != NGX_DECLINED) {
        if (ngx_http_heavybag_finalize_decision(r, ctx, wlcf,
                HEAVYBAG_REASON_ARGS, rc, cc16) == NGX_DECLINED)
        {
            return NGX_DECLINED;   /* detect: would-block recorded, allow */
        }

        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "heavybag: args signature blocked (%i)", rc);

        return rc;
    }

    rc = ngx_http_heavybag_sig_cookie_lookup(r, wlcf->sig_re[HEAVYBAG_SIG_COOKIE]);
    if (rc != NGX_DECLINED) {
        if (ngx_http_heavybag_finalize_decision(r, ctx, wlcf,
                HEAVYBAG_REASON_COOKIE, rc, cc16) == NGX_DECLINED)
        {
            return NGX_DECLINED;   /* detect: would-block recorded, allow */
        }

        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "heavybag: cookie signature blocked (%i)", rc);

        return rc;
    }

    if (r->headers_in.referer != NULL) {
        rc = ngx_http_heavybag_sig_lookup_decoded(r, wlcf->sig_re[HEAVYBAG_SIG_REFERER],
                                             &r->headers_in.referer->value);
        if (rc != NGX_DECLINED) {
            if (ngx_http_heavybag_finalize_decision(r, ctx, wlcf,
                    HEAVYBAG_REASON_REFERER, rc, cc16) == NGX_DECLINED)
            {
                return NGX_DECLINED;   /* detect: would-block recorded, allow */
            }

            ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                          "heavybag: referer signature blocked (%i)", rc);

            return rc;
        }
    }

allowed:

    /* allowed: record the (allowlist / verified_bot / none) reason and the
     * allow counters. VERIFIED_BOT needs no extra counter here: its own
     * http_verified_bot_geo_bypass is bumped where the verdict is lifted. */
    ctx->reason = verdict.reason;
    ctx->verdict_set = 1;

    if (sh != NULL) {
        (void) ngx_atomic_fetch_add(&sh->http_allowed, 1);
        if (verdict.reason == HEAVYBAG_REASON_ALLOWLIST) {
            (void) ngx_atomic_fetch_add(&sh->http_allowlist_hits, 1);
        }
        if (idx < sh->nvhosts) {
            v = ngx_http_heavybag_stat_vhost(sh, idx);
            (void) ngx_atomic_fetch_add(&v->allowed, 1);
        }
    }

    if (verdict.geo_valid) {
        ngx_http_heavybag_stat_cc_bump(sh, cc16, 0);
    }

    return NGX_DECLINED;
}


static void *
ngx_http_heavybag_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_heavybag_loc_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_heavybag_loc_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    /*
     * ngx_pcalloc() zeroes the block; pointers (scanner_re[]) and the
     * scanner_list str are therefore NULL/empty. Flags that need an
     * explicit "unset" sentinel use NGX_CONF_UNSET so merge can tell
     * inherited from default.
     */
    conf->mode = NGX_CONF_UNSET_UINT;
    conf->bot_block = NGX_CONF_UNSET;
    conf->fake_bot_block = NGX_CONF_UNSET;
    conf->geo_whitelist_verified_bot = NGX_CONF_UNSET;
    conf->spoof_block = NGX_CONF_UNSET;
    conf->mail_failopen = NGX_CONF_UNSET;
    conf->allowlist_scope = NGX_CONF_UNSET_UINT;
    conf->reason_header = NGX_CONF_UNSET;

    return conf;
}


/*
 * nginx merge step: for every conf field unset at this location level,
 * inherit the parent value -- mode (fail-closed default), the compiled
 * scanner and UA buckets, server token, all reputation data (geo db,
 * country/asn/flag lists, block and allow CIDR lists), trusted proxies,
 * the method allow/deny filters and the backend MTA pair. Warns when a
 * country whitelist is configured without a geo database.
 */
static char *
ngx_http_heavybag_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_heavybag_loc_conf_t  *prev = parent;
    ngx_http_heavybag_loc_conf_t  *conf = child;
    ngx_uint_t                i;

    /* fail-CLOSED default: an unset waf gate enforces (never silently off) */
    ngx_conf_merge_uint_value(conf->mode, prev->mode, HEAVYBAG_MODE_ENFORCE);
    ngx_conf_merge_value(conf->bot_block, prev->bot_block, 0);
    ngx_conf_merge_value(conf->fake_bot_block, prev->fake_bot_block, 0);
    ngx_conf_merge_value(conf->geo_whitelist_verified_bot,
                         prev->geo_whitelist_verified_bot, 0);
    ngx_conf_merge_value(conf->spoof_block, prev->spoof_block, 0);
    /* default ON: preserve the historic fail-OPEN on a bad mail Client-IP */
    ngx_conf_merge_value(conf->mail_failopen, prev->mail_failopen, 1);
    ngx_conf_merge_uint_value(conf->allowlist_scope, prev->allowlist_scope,
                              HEAVYBAG_ALLOWLIST_FULL);
    ngx_conf_merge_value(conf->reason_header, prev->reason_header, 0);

    /*
     * UA classification slots, gated on the LIST-PATH sentinel, not on the
     * compiled regex (ua-list-01): an explicitly configured but empty (or
     * all-comment) list compiles to a NULL ua_re[cat], and keying the inherit
     * off that NULL silently re-imported the parent's regex -- so a location
     * could not turn a category off, it only looked like it could. The path
     * sentinel says "this level owns the slot" even when the compiled result
     * is "match nothing", which is the sig_list[] / verified_bot_list[] model.
     */
    for (i = 0; i < HEAVYBAG_UA_LIST_MAX; i++) {
        if (conf->ua_list[i].data == NULL) {
            conf->ua_list[i] = prev->ua_list[i];
            conf->ua_re[i] = prev->ua_re[i];
        }
    }

    /*
     * Inherit the scanner buckets as one unit, gated on the list sentinel: a
     * child that defines ANY scanner list owns all three buckets (no parent
     * 403/444 leak); a child with no list inherits all of them -- the sig_re
     * model below.
     */
    if (conf->scanner_list.data == NULL) {
        conf->scanner_list = prev->scanner_list;
        for (i = 0; i < HEAVYBAG_ACTION_MAX; i++) {
            conf->scanner_re[i] = prev->scanner_re[i];
        }
    }

    /* inherit each whole sig_re[] row when this level defined no such list */
    for (i = 0; i < HEAVYBAG_SIG_LIST_MAX; i++) {
        if (conf->sig_list[i].data == NULL) {
            conf->sig_list[i] = prev->sig_list[i];
            ngx_memcpy(conf->sig_re[i], prev->sig_re[i],
                       sizeof(prev->sig_re[i]));
        }
    }

    /* inherit each verified-bot CIDR list + its path sentinel when unset here */
    for (i = 0; i < HEAVYBAG_UA_LIST_MAX; i++) {
        if (conf->verified_bot_list[i].data == NULL) {
            conf->verified_bot_list[i] = prev->verified_bot_list[i];
            conf->verified_bot_cidrs[i] = prev->verified_bot_cidrs[i];
        }
    }

    /* FCrDNS suffixes: per class, a level that set a class owns it outright */
    for (i = 0; i < HEAVYBAG_UA_LIST_MAX; i++) {
        if (conf->rdns_suffixes[i] == NULL) {
            conf->rdns_suffixes[i] = prev->rdns_suffixes[i];
        }
    }

    /*
     * An effective waf_verified_bot_rdns needs the shared cache (http{} is
     * fully parsed by merge time, so directive order does not matter) and a
     * real resolver for THIS location: nginx gives an unset `resolver` a dummy
     * with no name servers, on which every lookup would fail -- the feature
     * would silently never verify anything. Both are config errors, not a
     * runtime surprise. cf->ctx->loc_conf is the conf being merged here.
     */
    if (conf->rdns_suffixes[HEAVYBAG_UA_CRAWLER] != NULL
        || conf->rdns_suffixes[HEAVYBAG_UA_AI_CRAWLER] != NULL)
    {
        ngx_http_heavybag_main_conf_t  *wmcf;
        ngx_http_core_loc_conf_t       *clcf;

        wmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_heavybag_module);

        if (wmcf->rdns_zone == NULL) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "waf_verified_bot_rdns requires "
                               "\"waf_rdns_cache zone=<size>\" in http{}");
            return NGX_CONF_ERROR;
        }

        clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);

        if (clcf->resolver == NULL || clcf->resolver->connections.nelts == 0) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "waf_verified_bot_rdns requires a \"resolver\" "
                               "for every server / location it applies to "
                               "(none configured for \"%V\")", &clcf->name);
            return NGX_CONF_ERROR;
        }
    }

    /* inherit the JA4 family table + its path sentinel when unset here */
    if (conf->ja4_list.data == NULL) {
        conf->ja4_list = prev->ja4_list;
        conf->ja4_table = prev->ja4_table;
    }

    ngx_conf_merge_str_value(conf->server_token, prev->server_token,
                             NGX_HTTP_HEAVYBAG_DEFAULT_TOKEN);

    /*
     * Reputation data (geo db, country/asn/flag policy, block/allow CIDR):
     * inherited and then validated by the shared layer in heavybag_reputation.c,
     * which the stream head calls the same way -- the two hand-written copies
     * had already drifted (rep-conf-01). Validation runs AFTER the whole merge
     * so it judges the full effective config.
     */
    ngx_http_heavybag_rep_conf_merge(&prev->rep, &conf->rep);

    if (ngx_http_heavybag_rep_conf_validate(cf, &conf->rep) != NGX_CONF_OK) {
        return NGX_CONF_ERROR;
    }

    if (conf->trusted_proxy == NULL) {
        conf->trusted_proxy = prev->trusted_proxy;
    }

    /* method filter: inherit each list independently when unset at this level */
    if (!conf->method_allow_set) {
        conf->method_allow_set = prev->method_allow_set;
        conf->allow_mask = prev->allow_mask;
        conf->allow_list = prev->allow_list;
    }
    if (!conf->method_deny_set) {
        conf->method_deny_set = prev->method_deny_set;
        conf->deny_mask = prev->deny_mask;
        conf->deny_list = prev->deny_list;
    }

    /* backend MTA is set as a pair; inherit together when unset here */
    if (conf->mail_backend_addr.data == NULL) {
        conf->mail_backend_addr = prev->mail_backend_addr;
        conf->mail_backend_port = prev->mail_backend_port;
    }

    /* mail auth_http shared secret: inherit when this level did not set one.
     * NULL data (not len) is the sentinel -- the setter rejects an empty
     * token, so a configured secret always has data != NULL. Unset at every
     * level leaves it empty, which is the fail-closed default. */
    if (conf->mail_trusted_secret.data == NULL) {
        conf->mail_trusted_secret = prev->mail_trusted_secret;
    }

    /* rate-limit rules: inherit the whole set when this level defined none */
    if (conf->rate_rules == NULL) {
        conf->rate_rules = prev->rate_rules;
    }

    return NGX_CONF_OK;
}


/*
 * Per-server conf carries only the per-vhost status slot index. It is not
 * set by any directive: create leaves it UNSET and the postconfiguration
 * walk (ngx_http_heavybag_stat_assign_vhosts) assigns a sequential index per
 * server{}. The hot path bounds-checks the index against nvhosts and falls
 * back to slot 0 if it is somehow still UNSET.
 */
static void *
ngx_http_heavybag_create_srv_conf(ngx_conf_t *cf)
{
    ngx_http_heavybag_srv_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_heavybag_srv_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->stat_index = NGX_CONF_UNSET_UINT;

    return conf;
}


static char *
ngx_http_heavybag_merge_srv_conf(ngx_conf_t *cf, void *parent, void *child)
{
    /* stat_index is assigned by the postconfiguration vhost walk, not merged */
    return NGX_CONF_OK;
}


/*
 * waf_scanner_list <path>: load the scanner signature list. Guards against
 * a duplicate directive, then delegates to scanner_compile which reads the
 * file and compiles the per-action buckets.
 */
static char *
ngx_http_heavybag_set_scanner_list(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_heavybag_loc_conf_t  *wlcf = conf;
    ngx_str_t                *value;

    if (wlcf->scanner_list.data != NULL) {
        return "is duplicate";
    }

    value = cf->args->elts;

    if (ngx_http_heavybag_scanner_compile(cf, &value[1], wlcf->scanner_re)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    wlcf->scanner_list = value[1];

    return NGX_CONF_OK;
}


/*
 * waf_{args,cookie,referer}_list <path>: load an action-bucketed signature
 * list into one sig_re[cat][] row. The subject category is carried in
 * cmd->post so the three directives share this single setter (mirrors
 * ngx_http_heavybag_set_ua_list). Reuses the scanner compile machinery verbatim;
 * the only WAF difference is which request field is matched at runtime.
 */
static char *
ngx_http_heavybag_set_sig_list(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_heavybag_loc_conf_t  *wlcf = conf;
    ngx_str_t                *value = cf->args->elts;
    ngx_http_heavybag_sig_e        cat;

    cat = (ngx_http_heavybag_sig_e) (uintptr_t) cmd->post;

    if (wlcf->sig_list[cat].data != NULL) {
        return "is duplicate";
    }

    if (ngx_http_heavybag_scanner_compile(cf, &value[1], wlcf->sig_re[cat])
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    wlcf->sig_list[cat] = value[1];

    return NGX_CONF_OK;
}


/*
 * waf_{scanner_ua,ai_crawler,crawler,bot}_list <path>: load a UA signature
 * list into one ua_re[] slot. The category is carried in cmd->post so the
 * four directives share this single setter. ua_list[cat] is the path sentinel
 * for the duplicate guard and inherit-on-merge (mirrors sig_list[]): an empty
 * list compiles to a NULL regex, so the regex itself cannot carry either role.
 */
static char *
ngx_http_heavybag_set_ua_list(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_heavybag_loc_conf_t  *wlcf = conf;
    ngx_str_t                *value = cf->args->elts;
    ngx_http_heavybag_ua_e         cat;

    cat = (ngx_http_heavybag_ua_e) (uintptr_t) cmd->post;

    if (wlcf->ua_list[cat].data != NULL) {
        return "is duplicate";
    }

    if (ngx_http_heavybag_ua_list_compile(cf, wlcf, &value[1], cat) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    wlcf->ua_list[cat] = value[1];

    return NGX_CONF_OK;
}


/*
 * waf_ja4_list <path>: load the JA4 fingerprint -> coarse-TLS-family table.
 * ja4_list is the path sentinel for the duplicate guard and inherit-on-merge
 * (mirrors verified_bot_list[]). Optional directive; when absent the JA4 half
 * of $waf_ua_is_spoofed is inert and the signal degrades to CIDR-only.
 */
static char *
ngx_http_heavybag_set_ja4_list(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_heavybag_loc_conf_t  *wlcf = conf;
    ngx_str_t                *value = cf->args->elts;

    if (wlcf->ja4_list.data != NULL) {
        return "is duplicate";
    }

    if (ngx_http_heavybag_ja4_list_compile(cf, wlcf, &value[1]) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    wlcf->ja4_list = value[1];

    return NGX_CONF_OK;
}


/*
 * waf_verified_bot <class> <cidr-path>: load a published CIDR allowlist for one
 * positively-verifiable UA class. The class token ("crawler" / "ai_crawler")
 * maps to a UA enum, so this single TAKE2 directive serves both classes; any
 * other class is a config error. A request claiming that class whose canonical
 * client IP falls outside the loaded range is a fake bot, blocked in PREACCESS
 * when waf_fake_bot_block is on. Unlike the ua/sig list setters this carries the
 * class in an argument, not cmd->post.
 */
static char *
ngx_http_heavybag_set_verified_bot(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_heavybag_loc_conf_t  *wlcf = conf;
    ngx_str_t                *value = cf->args->elts;
    ngx_http_heavybag_ua_e         cat;

    /*
     * Map the class token to a UA enum. The map MUST only ever yield a value
     * < HEAVYBAG_UA_LIST_MAX so verified_bot_cidrs[cat] is provably in bounds; an
     * unknown class is rejected, never silently ignored.
     */
    if (value[1].len == sizeof("crawler") - 1
        && ngx_strncmp(value[1].data, "crawler", value[1].len) == 0)
    {
        cat = HEAVYBAG_UA_CRAWLER;

    } else if (value[1].len == sizeof("ai_crawler") - 1
               && ngx_strncmp(value[1].data, "ai_crawler", value[1].len) == 0)
    {
        cat = HEAVYBAG_UA_AI_CRAWLER;

    } else {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "waf_verified_bot: unknown class \"%V\" "
            "(expected \"crawler\" or \"ai_crawler\")", &value[1]);
        return NGX_CONF_ERROR;
    }

    if (wlcf->verified_bot_list[cat].data != NULL) {
        return "is duplicate";
    }

    if (ngx_http_heavybag_verified_bot_compile(cf, &wlcf->verified_bot_cidrs[cat],
                                          &value[2])
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    wlcf->verified_bot_list[cat] = value[2];

    return NGX_CONF_OK;
}


/*
 * waf_verified_bot_rdns <crawler|ai_crawler> <suffix> [suffix...]: the FCrDNS
 * hostname suffixes for one verifiable class. Each suffix is normalized to
 * lower case with one leading and one trailing dot dropped, so ".googlebot.com",
 * "googlebot.com" and "googlebot.com." all mean "googlebot.com or any name
 * below it". Rejected: empty labels, bytes outside [a-z0-9-], longer than a DNS
 * name, or a single label ("com" would let anyone who controls a .com zone
 * verify). Also rejected: a suffix equal to or below a known shared-tenant
 * zone (ngx_http_heavybag_rdns_shared_zones) -- any cloud / hosting customer
 * can set a forward-confirming PTR there (e.g. every GCE VM has one under
 * bc.googleusercontent.com), so such a suffix would be a full bypass.
 * Setting a class replaces the parent level's list for that class; the same
 * class twice at one level is a duplicate. The waf_rdns_cache and resolver
 * requirements are checked at merge, once the whole http{} is known.
 */

/* zones where tenants control (forward-confirming) PTR names; lower-case,
 * matched on a label boundary against the normalized suffix */
static ngx_str_t  ngx_http_heavybag_rdns_shared_zones[] = {
    ngx_string("googleusercontent.com"),
    ngx_string("amazonaws.com"),          /* incl. compute.amazonaws.com */
    ngx_string("cloudapp.azure.com"),
    ngx_string("cloudapp.net"),
    ngx_string("azurewebsites.net"),
    ngx_string("cloudfront.net"),
    ngx_string("appspot.com"),
    ngx_string("herokuapp.com"),
    ngx_string("linodeusercontent.com"),
    ngx_string("digitaloceanspaces.com"),
    ngx_string("vultrusercontent.com"),
    ngx_null_string
};


static char *
ngx_http_heavybag_set_verified_bot_rdns(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf)
{
    ngx_http_heavybag_loc_conf_t  *wlcf = conf;

    u_char                  *p;
    size_t                   i;
    ngx_str_t               *value, s, *sfx, *z;
    ngx_uint_t               n, dots;
    ngx_array_t             *list;
    ngx_http_heavybag_ua_e   cat;

    value = cf->args->elts;

    if (value[1].len == sizeof("crawler") - 1
        && ngx_strncmp(value[1].data, "crawler", value[1].len) == 0)
    {
        cat = HEAVYBAG_UA_CRAWLER;

    } else if (value[1].len == sizeof("ai_crawler") - 1
               && ngx_strncmp(value[1].data, "ai_crawler", value[1].len) == 0)
    {
        cat = HEAVYBAG_UA_AI_CRAWLER;

    } else {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "waf_verified_bot_rdns: unknown class \"%V\" "
            "(expected \"crawler\" or \"ai_crawler\")", &value[1]);
        return NGX_CONF_ERROR;
    }

    if (wlcf->rdns_suffixes[cat] != NULL) {
        return "is duplicate";
    }

    list = ngx_array_create(cf->pool, cf->args->nelts - 2, sizeof(ngx_str_t));
    if (list == NULL) {
        return NGX_CONF_ERROR;
    }

    for (n = 2; n < cf->args->nelts; n++) {

        s = value[n];

        if (s.len > 0 && s.data[0] == '.') {
            s.data++;
            s.len--;
        }

        if (s.len > 0 && s.data[s.len - 1] == '.') {
            s.len--;
        }

        if (s.len == 0 || s.len > HEAVYBAG_RDNS_HOST_MAX) {
            goto invalid;
        }

        p = ngx_pnalloc(cf->pool, s.len);
        if (p == NULL) {
            return NGX_CONF_ERROR;
        }

        dots = 0;

        for (i = 0; i < s.len; i++) {
            p[i] = ngx_tolower(s.data[i]);

            if (p[i] == '.') {
                if (i == 0 || i == s.len - 1 || p[i - 1] == '.') {
                    goto invalid;
                }
                dots++;
                continue;
            }

            if (!((p[i] >= 'a' && p[i] <= 'z') || (p[i] >= '0' && p[i] <= '9')
                  || p[i] == '-'))
            {
                goto invalid;
            }
        }

        if (dots == 0) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                "waf_verified_bot_rdns: suffix \"%V\" is a single label; "
                "use at least a registered domain (e.g. \"googlebot.com\")",
                &value[n]);
            return NGX_CONF_ERROR;
        }

        s.data = p;

        for (z = ngx_http_heavybag_rdns_shared_zones; z->len; z++) {

            if (s.len < z->len
                || ngx_memcmp(s.data + s.len - z->len, z->data, z->len) != 0
                || (s.len > z->len && s.data[s.len - z->len - 1] != '.'))
            {
                continue;
            }

            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                "waf_verified_bot_rdns: suffix \"%V\" is inside the "
                "shared-tenant zone \"%V\": any customer of that hosting / "
                "cloud provider can get a forward-confirming PTR there, so it "
                "verifies nothing; use only zones exclusive to the crawler "
                "operator (e.g. \"googlebot.com\", \"search.msn.com\")",
                &value[n], z);
            return NGX_CONF_ERROR;
        }

        sfx = ngx_array_push(list);
        if (sfx == NULL) {
            return NGX_CONF_ERROR;
        }

        sfx->data = p;
        sfx->len = s.len;
    }

    wlcf->rdns_suffixes[cat] = list;

    return NGX_CONF_OK;

invalid:

    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                       "waf_verified_bot_rdns: invalid suffix \"%V\"", &value[n]);
    return NGX_CONF_ERROR;
}


/*
 * waf_rdns_cache zone=<size> [valid=<time>] [invalid=<time>]: declare the one
 * shared FCrDNS result cache (http{} only). valid = TTL of a confirmed entry
 * (default 1h), invalid = TTL of a negative one (default 10m); errors and
 * timeouts are always cached for HEAVYBAG_RDNS_ERROR_TTL (60s) to bound the
 * DNS load an unresolvable source can cause. 0 disables caching that outcome.
 */
static char *
ngx_http_heavybag_set_rdns_cache(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_heavybag_main_conf_t  *wmcf = conf;

    ssize_t                          size;
    ngx_int_t                        t;
    ngx_str_t                       *value, s, name;
    ngx_uint_t                       i;
    ngx_shm_zone_t                  *zone;
    ngx_http_heavybag_rdns_cache_t  *cache;

    if (wmcf->rdns_zone != NULL) {
        return "is duplicate";
    }

    cache = ngx_pcalloc(cf->pool, sizeof(ngx_http_heavybag_rdns_cache_t));
    if (cache == NULL) {
        return NGX_CONF_ERROR;
    }

    cache->valid = 3600;
    cache->invalid = 600;
    size = 0;

    value = cf->args->elts;

    for (i = 1; i < cf->args->nelts; i++) {

        if (ngx_strncmp(value[i].data, "zone=", 5) == 0) {
            s.data = value[i].data + 5;
            s.len = value[i].len - 5;

            size = ngx_parse_size(&s);
            if (size == NGX_ERROR || size < (ssize_t) (8 * ngx_pagesize)) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "waf_rdns_cache: invalid or too-small zone "
                                   "size \"%V\" (need at least %uz bytes)",
                                   &value[i], (size_t) (8 * ngx_pagesize));
                return NGX_CONF_ERROR;
            }

            continue;
        }

        if (ngx_strncmp(value[i].data, "valid=", 6) == 0
            || ngx_strncmp(value[i].data, "invalid=", 8) == 0)
        {
            s.data = (u_char *) ngx_strchr(value[i].data, '=') + 1;
            s.len = value[i].data + value[i].len - s.data;

            t = ngx_parse_time(&s, 1);
            if (t == NGX_ERROR) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "waf_rdns_cache: invalid time \"%V\"",
                                   &value[i]);
                return NGX_CONF_ERROR;
            }

            if (value[i].data[0] == 'v') {
                cache->valid = (time_t) t;
            } else {
                cache->invalid = (time_t) t;
            }

            continue;
        }

        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "waf_rdns_cache: invalid parameter \"%V\"", &value[i]);
        return NGX_CONF_ERROR;
    }

    if (size == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "waf_rdns_cache: \"zone=<size>\" is required");
        return NGX_CONF_ERROR;
    }

    ngx_str_set(&name, "waf_rdns");

    zone = ngx_shared_memory_add(cf, &name, (size_t) size,
                                 &ngx_http_heavybag_module);
    if (zone == NULL) {
        return NGX_CONF_ERROR;
    }

    if (zone->data != NULL) {
        return "is duplicate";
    }

    zone->init = ngx_http_heavybag_rdns_init_zone;
    zone->data = cache;

    wmcf->rdns_zone = zone;

    return NGX_CONF_OK;
}


/*
 * waf_geo_db / waf_geo_block / waf_asn_block: the HTTP half of the shared
 * reputation directive layer (rep-conf-01). Every one of these is a two-line
 * wrapper that dereferences this head's conf struct and hands the embedded
 * ngx_heavybag_rep_conf_t to the single implementation in
 * heavybag_reputation.c; the stream head wraps the same workers.
 */
static char *
ngx_http_heavybag_set_geo_db(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_heavybag_loc_conf_t  *wlcf = conf;

    return ngx_http_heavybag_rep_set_geo_db(cf, &wlcf->rep);
}


static char *
ngx_http_heavybag_set_geo_block(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_heavybag_loc_conf_t  *wlcf = conf;

    return ngx_http_heavybag_rep_set_geo_block(cf, &wlcf->rep);
}


static char *
ngx_http_heavybag_set_asn_block(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_heavybag_loc_conf_t  *wlcf = conf;

    return ngx_http_heavybag_rep_set_asn_block(cf, &wlcf->rep);
}


/*
 * Standard HTTP method name -> NGX_HTTP_* request-method bit. Names not in
 * this table (TRACK, DEBUG, ...) are kept verbatim in a string list and
 * matched against r->method_name at runtime.
 */
static const struct {
    ngx_str_t   name;
    ngx_uint_t  bit;
} ngx_http_heavybag_method_bits[] = {
    { ngx_string("GET"),       NGX_HTTP_GET       },
    { ngx_string("HEAD"),      NGX_HTTP_HEAD      },
    { ngx_string("POST"),      NGX_HTTP_POST      },
    { ngx_string("PUT"),       NGX_HTTP_PUT       },
    { ngx_string("DELETE"),    NGX_HTTP_DELETE    },
    { ngx_string("MKCOL"),     NGX_HTTP_MKCOL     },
    { ngx_string("COPY"),      NGX_HTTP_COPY      },
    { ngx_string("MOVE"),      NGX_HTTP_MOVE      },
    { ngx_string("OPTIONS"),   NGX_HTTP_OPTIONS   },
    { ngx_string("PROPFIND"),  NGX_HTTP_PROPFIND  },
    { ngx_string("PROPPATCH"), NGX_HTTP_PROPPATCH },
    { ngx_string("LOCK"),      NGX_HTTP_LOCK      },
    { ngx_string("UNLOCK"),    NGX_HTTP_UNLOCK    },
    { ngx_string("PATCH"),     NGX_HTTP_PATCH     },
    { ngx_string("TRACE"),     NGX_HTTP_TRACE     },
    { ngx_null_string, 0 }
};


/*
 * Shared worker for waf_method_allow / waf_method_deny: map each argument to
 * its NGX_HTTP_* bit (OR-ed into *mask), or -- for a non-standard method name
 * -- append the verbatim token to *list (created on first use).
 */
static char *
ngx_http_heavybag_method_list_add(ngx_conf_t *cf, ngx_uint_t *mask,
    ngx_array_t **list)
{
    ngx_str_t   *value = cf->args->elts;
    ngx_str_t   *s;
    ngx_uint_t   i, j;

    for (i = 1; i < cf->args->nelts; i++) {

        for (j = 0; ngx_http_heavybag_method_bits[j].name.len; j++) {
            if (value[i].len == ngx_http_heavybag_method_bits[j].name.len
                && ngx_strncasecmp(value[i].data,
                                   ngx_http_heavybag_method_bits[j].name.data,
                                   value[i].len) == 0)
            {
                *mask |= ngx_http_heavybag_method_bits[j].bit;
                break;
            }
        }

        if (ngx_http_heavybag_method_bits[j].name.len != 0) {
            continue;   /* matched a standard method bit */
        }

        /* non-standard method name -> verbatim string list */
        if (*list == NULL) {
            *list = ngx_array_create(cf->pool, 4, sizeof(ngx_str_t));
            if (*list == NULL) {
                return NGX_CONF_ERROR;
            }
        }

        s = ngx_array_push(*list);
        if (s == NULL) {
            return NGX_CONF_ERROR;
        }

        *s = value[i];
    }

    return NGX_CONF_OK;
}


/*
 * waf_method_allow <METHOD>...: only the listed methods pass; everything else
 * is hidden (404). Whitelist; wins over waf_method_deny.
 */
static char *
ngx_http_heavybag_set_method_allow(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_heavybag_loc_conf_t  *wlcf = conf;

    wlcf->method_allow_set = 1;

    return ngx_http_heavybag_method_list_add(cf, &wlcf->allow_mask,
                                        &wlcf->allow_list);
}


/*
 * waf_method_deny <METHOD>...: the listed methods are hidden (404); everything
 * else passes. Blacklist; narrows after the whitelist.
 */
static char *
ngx_http_heavybag_set_method_deny(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_heavybag_loc_conf_t  *wlcf = conf;

    wlcf->method_deny_set = 1;

    return ngx_http_heavybag_method_list_add(cf, &wlcf->deny_mask,
                                        &wlcf->deny_list);
}


/* waf_geo_whitelist <CC>... / waf_flag_block <flag>...: shared-layer wrappers */
static char *
ngx_http_heavybag_set_geo_whitelist(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_heavybag_loc_conf_t  *wlcf = conf;

    return ngx_http_heavybag_rep_set_geo_whitelist(cf, &wlcf->rep);
}


static char *
ngx_http_heavybag_set_flag_block(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_heavybag_loc_conf_t  *wlcf = conf;

    return ngx_http_heavybag_rep_set_flag_block(cf, &wlcf->rep);
}


/*
 * waf_trusted_proxy <CIDR>: append a network to the trusted-proxy list so
 * its forwarded-for client address is honoured instead of the peer IP.
 */
static char *
ngx_http_heavybag_set_trusted_proxy(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_heavybag_loc_conf_t  *wlcf = conf;
    ngx_str_t                *value = cf->args->elts;

    if (ngx_http_heavybag_cidr_add(cf, &wlcf->trusted_proxy, &value[1]) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


/* waf_blocklist <CIDR> / waf_allowlist <CIDR>: shared-layer wrappers */
static char *
ngx_http_heavybag_set_blocklist(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_heavybag_loc_conf_t  *wlcf = conf;

    return ngx_http_heavybag_rep_set_blocklist(cf, &wlcf->rep);
}


static char *
ngx_http_heavybag_set_allowlist(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_heavybag_loc_conf_t  *wlcf = conf;

    return ngx_http_heavybag_rep_set_allowlist(cf, &wlcf->rep);
}


/*
 * waf_mail_auth: turn this location into the ngx_mail auth_http endpoint
 * by installing the SMTP content handler. Reputation directives on the
 * same location (or inherited) drive the verdict.
 */
static char *
ngx_http_heavybag_set_mail_auth(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_core_loc_conf_t  *clcf;

    clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);
    clcf->handler = ngx_http_heavybag_authhttp_handler;

    return NGX_CONF_OK;
}


/*
 * waf_mail_backend <addr> <port>: the upstream MTA returned as
 * Auth-Server/Auth-Port on allow. <addr> must be a numeric IP -- the mail
 * module parses it with ngx_parse_addr(), which rejects hostnames.
 */
static char *
ngx_http_heavybag_set_mail_backend(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_heavybag_loc_conf_t  *wlcf = conf;
    ngx_str_t                *value = cf->args->elts;
    ngx_addr_t                addr;
    ngx_int_t                 port;

    if (wlcf->mail_backend_addr.data != NULL) {
        return "is duplicate";
    }

    if (ngx_parse_addr(cf->pool, &addr, value[1].data, value[1].len)
        != NGX_OK)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "waf_mail_backend address \"%V\" is not a numeric "
                           "IP (the mail proxy cannot resolve hostnames)",
                           &value[1]);
        return NGX_CONF_ERROR;
    }

    port = ngx_atoi(value[2].data, value[2].len);
    if (port == NGX_ERROR || port < 1 || port > 65535) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "waf_mail_backend port \"%V\" is invalid",
                           &value[2]);
        return NGX_CONF_ERROR;
    }

    wlcf->mail_backend_addr = value[1];
    wlcf->mail_backend_port = value[2];

    return NGX_CONF_OK;
}


/*
 * waf_mail_trusted_secret <token>: the shared secret that authenticates the
 * caller of the SMTP auth_http endpoint. The operator mirrors it on the mail
 * side with `auth_http_header X-WAF-Key "<token>";` so ngx_mail attaches the
 * header to every auth request; the content handler then honours the
 * forwarded Client-IP only when that header constant-time-matches this value
 * (heavybag_authhttp.c). An empty token is rejected here rather than silently
 * degrading the location to fail-closed: an operator who typed the directive
 * meant to enable the feature.
 */
static char *
ngx_http_heavybag_set_mail_secret(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_heavybag_loc_conf_t  *wlcf = conf;
    ngx_str_t                *value = cf->args->elts;

    if (wlcf->mail_trusted_secret.data != NULL) {
        return "is duplicate";
    }

    if (value[1].len == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "waf_mail_trusted_secret must not be empty "
                           "(an empty token can never authenticate a caller)");
        return NGX_CONF_ERROR;
    }

    wlcf->mail_trusted_secret = value[1];

    return NGX_CONF_OK;
}


/*
 * waf_status: turn this location into the lock-free statistics endpoint by
 * installing the content handler. Operators are expected to wrap it in an
 * access-restricted location (allow/deny); the access phase runs before this
 * content handler, so policy is enforced before any counter is rendered.
 */
static char *
ngx_http_heavybag_set_status(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_core_loc_conf_t  *clcf;

    clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);
    clcf->handler = ngx_http_heavybag_status_handler;

    return NGX_CONF_OK;
}


/*
 * waf_rate_zone size=<size>: declare the single process-wide per-IP rate-limit
 * shm zone (http{} main scope). Created immediately (like limit_req_zone) so a
 * later waf_rate_limit can verify the zone exists; the stream head resolves the
 * SAME zone size-0. The argument follows the standard "size=10m" form.
 */
static char *
ngx_http_heavybag_set_rate_zone(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ssize_t                    size;
    ngx_str_t                 *value, name, s;
    ngx_shm_zone_t            *zone;
    ngx_http_heavybag_main_conf_t  *wmcf;

    wmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_heavybag_module);

    if (wmcf->rate_zone != NULL) {
        return "is duplicate";
    }

    value = cf->args->elts;

    if (value[1].len <= 5 || ngx_strncmp(value[1].data, "size=", 5) != 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "waf_rate_zone: expected \"size=<size>\"");
        return NGX_CONF_ERROR;
    }

    s.data = value[1].data + 5;
    s.len = value[1].len - 5;

    size = ngx_parse_size(&s);
    if (size == NGX_ERROR || size < (ssize_t) (8 * ngx_pagesize)) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "waf_rate_zone: invalid or too-small size \"%V\" "
                           "(need at least %uz bytes)",
                           &value[1], (size_t) (8 * ngx_pagesize));
        return NGX_CONF_ERROR;
    }

    ngx_str_set(&name, "waf_rate");

    zone = ngx_shared_memory_add(cf, &name, (size_t) size,
                                 &ngx_http_heavybag_module);
    if (zone == NULL) {
        return NGX_CONF_ERROR;
    }

    if (zone->init != NULL) {
        return "is duplicate";
    }

    zone->init = ngx_http_heavybag_rate_init_zone;
    /* zone->data left NULL: init sizes the table from shm.size */

    wmcf->rate_zone = zone;

    return NGX_CONF_OK;
}


/*
 * waf_rate_limit rate=Nr/s|Nr/m|Nr/h [burst=N] [for_geo=CC,...]: append a
 * per-IP token-bucket rule to this location. Requires waf_rate_zone to be
 * declared earlier in http{} (the shared backing store). The parse + bounds
 * checks live in ngx_http_heavybag_rate_rule_add (shared with the stream head).
 */
static char *
ngx_http_heavybag_set_rate_limit(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_heavybag_loc_conf_t   *wlcf = conf;
    ngx_http_heavybag_main_conf_t  *wmcf;

    wmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_heavybag_module);

    if (wmcf->rate_zone == NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "waf_rate_limit requires a waf_rate_zone declared "
                           "earlier in http{}");
        return NGX_CONF_ERROR;
    }

    return ngx_http_heavybag_rate_rule_add(cf, &wlcf->rate_rules);
}


/*
 * Register the three log variables, all NOCACHEABLE so the get_handler runs
 * on demand and works even where `waf off` skips the phase handlers (lazy
 * ctx alloc):
 *   $waf_type    - UA class (regular/crawler/ai-crawler/bot/scanner/empty)
 *   $waf_country - ISO-2 geo country (lazy lookup; one per request via ctx)
 *   $waf_reason  - verdict token from ngx_http_heavybag_reason_str[]
 *                  ("none" when allowed)
 */
static ngx_int_t
ngx_http_heavybag_preconfiguration(ngx_conf_t *cf)
{
    ngx_str_t             type_name = ngx_string("waf_type");
    ngx_str_t             country_name = ngx_string("waf_country");
    ngx_str_t             reason_name = ngx_string("waf_reason");
    ngx_str_t             asn_name = ngx_string("waf_asn");
    ngx_str_t             ja4_name = ngx_string("waf_ja4_hash");
    ngx_str_t             ua_browser_name = ngx_string("waf_ua_browser");
    ngx_str_t             ua_version_name = ngx_string("waf_ua_browser_version");
    ngx_str_t             ua_category_name = ngx_string("waf_ua_category");
    ngx_str_t             ua_vendor_name = ngx_string("waf_ua_vendor");
    ngx_str_t             ua_spoofed_name = ngx_string("waf_ua_is_spoofed");
    ngx_http_variable_t  *var;

    var = ngx_http_add_variable(cf, &type_name, NGX_HTTP_VAR_NOCACHEABLE);
    if (var == NULL) {
        return NGX_ERROR;
    }
    var->get_handler = ngx_http_heavybag_type_variable;

    var = ngx_http_add_variable(cf, &country_name, NGX_HTTP_VAR_NOCACHEABLE);
    if (var == NULL) {
        return NGX_ERROR;
    }
    var->get_handler = ngx_http_heavybag_country_variable;

    var = ngx_http_add_variable(cf, &reason_name, NGX_HTTP_VAR_NOCACHEABLE);
    if (var == NULL) {
        return NGX_ERROR;
    }
    var->get_handler = ngx_http_heavybag_reason_variable;

    var = ngx_http_add_variable(cf, &asn_name, NGX_HTTP_VAR_NOCACHEABLE);
    if (var == NULL) {
        return NGX_ERROR;
    }
    var->get_handler = ngx_http_heavybag_asn_variable;

    var = ngx_http_add_variable(cf, &ja4_name, NGX_HTTP_VAR_NOCACHEABLE);
    if (var == NULL) {
        return NGX_ERROR;
    }
    var->get_handler = ngx_http_heavybag_ja4_variable;

    var = ngx_http_add_variable(cf, &ua_browser_name, NGX_HTTP_VAR_NOCACHEABLE);
    if (var == NULL) {
        return NGX_ERROR;
    }
    var->get_handler = ngx_http_heavybag_ua_browser_variable;

    var = ngx_http_add_variable(cf, &ua_version_name, NGX_HTTP_VAR_NOCACHEABLE);
    if (var == NULL) {
        return NGX_ERROR;
    }
    var->get_handler = ngx_http_heavybag_ua_browser_version_variable;

    var = ngx_http_add_variable(cf, &ua_category_name, NGX_HTTP_VAR_NOCACHEABLE);
    if (var == NULL) {
        return NGX_ERROR;
    }
    var->get_handler = ngx_http_heavybag_ua_category_variable;

    var = ngx_http_add_variable(cf, &ua_vendor_name, NGX_HTTP_VAR_NOCACHEABLE);
    if (var == NULL) {
        return NGX_ERROR;
    }
    var->get_handler = ngx_http_heavybag_ua_vendor_variable;

    var = ngx_http_add_variable(cf, &ua_spoofed_name, NGX_HTTP_VAR_NOCACHEABLE);
    if (var == NULL) {
        return NGX_ERROR;
    }
    var->get_handler = ngx_http_heavybag_ua_spoofed_variable;

    return NGX_OK;
}


/*
 * $waf_type: the UA classification of the client (bot, crawler, ...) as a
 * string. Allocates the request ctx on first touch and lazily runs the UA
 * classifier once, then returns the cached category name.
 */
static ngx_int_t
ngx_http_heavybag_type_variable(ngx_http_request_t *r, ngx_http_variable_value_t *v,
    uintptr_t data)
{
    ngx_str_t                *s;
    ngx_http_heavybag_ctx_t       *ctx;
    ngx_http_heavybag_loc_conf_t  *wlcf;

    ctx = ngx_http_heavybag_get_ctx(r);
    if (ctx == NULL) {
        return NGX_ERROR;
    }

    if (!ctx->classified) {
        wlcf = ngx_http_get_module_loc_conf(r, ngx_http_heavybag_module);
        ngx_http_heavybag_ua_classify(r, wlcf, ctx);
    }

    s = &ngx_http_heavybag_type_str[ctx->ua];

    v->len = s->len;
    v->data = s->data;
    v->valid = 1;
    v->no_cacheable = 1;
    v->not_found = 0;

    return NGX_OK;
}


/*
 * Lazy fallback geo resolve for the $waf_country / $waf_asn getters on paths
 * where the preaccess reputation check did not run (or ran without a geo
 * lookup, e.g. `waf off` or an early allowlist return).
 *
 * ONE lookup fills BOTH halves: country and asn come out of the same
 * ngx_http_heavybag_geo_result_t, so the two getters can no longer each pay for
 * their own descent. geo_done and asn_done are therefore always set together
 * -- here and in the preaccess handler -- which is what makes the "at most ONE
 * geo lookup per request" contract true rather than half-true.
 */
static void
ngx_http_heavybag_resolve_geo_into_ctx(ngx_http_request_t *r,
    ngx_http_heavybag_ctx_t *ctx, ngx_http_heavybag_loc_conf_t *wlcf)
{
    struct sockaddr                 *sa;
    ngx_http_heavybag_geo_result_t   res;

    if (ctx->geo_done && ctx->asn_done) {
        return;
    }

    if (wlcf->rep.geo_db != NULL) {
        sa = ngx_http_heavybag_client_sa(r, wlcf, ctx);
        ngx_http_heavybag_geo_lookup(wlcf->rep.geo_db, sa, &res);

        if (res.found) {
            ctx->country[0] = res.country[0];
            ctx->country[1] = res.country[1];
            ctx->asn = res.asn;
        }
    }

    /* a lookup was attempted: both halves are resolved (miss -> stay unknown) */
    ctx->geo_done = 1;
    ctx->asn_done = 1;
}


/*
 * $waf_country: the geo country (ISO-2) of the request client, or not_found
 * when no geo record exists / geo is not configured. Reuses the ctx geo cache
 * so at most ONE geo lookup happens per request even when the preaccess
 * handler, geo blocking, the per-country counters and $waf_asn are all active:
 * once geo_done is set the lookup is never repeated.
 */
static ngx_int_t
ngx_http_heavybag_country_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_heavybag_ctx_t       *ctx;
    ngx_http_heavybag_loc_conf_t  *wlcf;

    ctx = ngx_http_heavybag_get_ctx(r);
    if (ctx == NULL) {
        return NGX_ERROR;
    }

    if (!ctx->geo_done) {
        wlcf = ngx_http_get_module_loc_conf(r, ngx_http_heavybag_module);
        ngx_http_heavybag_resolve_geo_into_ctx(r, ctx, wlcf);
    }

    /* country[0]==0: no record (or geo disabled) -> the variable is unset */
    if (ctx->country[0] == 0) {
        v->valid = 0;
        v->no_cacheable = 1;
        v->not_found = 1;
        return NGX_OK;
    }

    v->len = 2;
    v->data = ctx->country;
    v->valid = 1;
    v->no_cacheable = 1;
    v->not_found = 0;

    return NGX_OK;
}


/*
 * $waf_reason: the verdict token (none/allowlist/blocklist/geo/geo_whitelist/
 * flag/scanner_ua/empty_ua/scanner_path). ctx->reason is zero (HEAVYBAG_REASON_NONE
 * -> "none") until the preaccess handler resolves a verdict, so an allowed or
 * unclassified request renders "none".
 */
static ngx_int_t
ngx_http_heavybag_reason_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t           *s;
    ngx_http_heavybag_ctx_t  *ctx;

    ctx = ngx_http_heavybag_get_ctx(r);
    if (ctx == NULL) {
        return NGX_ERROR;
    }

    s = &ngx_http_heavybag_reason_str[ctx->reason];

    v->len = s->len;
    v->data = s->data;
    v->valid = 1;
    v->no_cacheable = 1;
    v->not_found = 0;

    return NGX_OK;
}


/*
 * $waf_asn: the autonomous-system number of the request client (decimal), or
 * not_found when no geo record exists / geo is not configured / asn==0. Reuses
 * the ctx asn cache (filled by the preaccess reputation check) so no extra geo
 * lookup happens on the hot path; falls back to the SHARED lazy resolve on
 * paths where preaccess did not run (e.g. `waf off`), which fills the country
 * half from the same lookup so $waf_country costs nothing extra.
 */
static ngx_int_t
ngx_http_heavybag_asn_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    u_char                        *p;
    ngx_http_heavybag_ctx_t       *ctx;
    ngx_http_heavybag_loc_conf_t  *wlcf;

    ctx = ngx_http_heavybag_get_ctx(r);
    if (ctx == NULL) {
        return NGX_ERROR;
    }

    if (!ctx->asn_done) {
        wlcf = ngx_http_get_module_loc_conf(r, ngx_http_heavybag_module);
        ngx_http_heavybag_resolve_geo_into_ctx(r, ctx, wlcf);
    }

    /* asn==0: no record (or geo disabled) -> the variable is unset */
    if (ctx->asn == 0) {
        v->valid = 0;
        v->no_cacheable = 1;
        v->not_found = 1;
        return NGX_OK;
    }

    p = ngx_pnalloc(r->pool, NGX_INT32_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    v->len = ngx_sprintf(p, "%uD", ctx->asn) - p;
    v->data = p;
    v->valid = 1;
    v->no_cacheable = 1;
    v->not_found = 0;

    return NGX_OK;
}


/*
 * Fetch the per-connection JA4 fingerprint (computed by the ClientHello callback
 * at handshake, stashed on the SSL connection ex-data) into *ja4. Leaves *ja4
 * len 0 on plain HTTP, when no JA4 was stored, or before the ex-index exists.
 * Connection-scoped and phase-independent: the $waf_ja4 variable and the UA<->JA4
 * spoof eval both read it on demand HERE, so it survives internal redirects and a
 * server-off / location-on config split that skip the early HTTP phases.
 */
void
ngx_http_heavybag_ja4_fetch(ngx_http_request_t *r, ngx_str_t *ja4)
{
    ja4->len = 0;
    ja4->data = NULL;

#if (NGX_HTTP_SSL)
    {
        ngx_str_t       *j;
        ngx_ssl_conn_t  *ssl_conn;

        if (ngx_http_heavybag_ja4_ssl_index >= 0
            && r->connection->ssl != NULL
            && (ssl_conn = r->connection->ssl->connection) != NULL)
        {
            j = SSL_get_ex_data(ssl_conn, ngx_http_heavybag_ja4_ssl_index);
            if (j != NULL && j->len != 0) {
                *ja4 = *j;
            }
        }
    }
#endif
}


/*
 * $waf_ja4_hash: the JA4 TLS fingerprint for this connection (see
 * ngx_http_heavybag_ja4_fetch). NOT recomputed here -- the raw ClientHello is
 * long gone by request time. not_found when no JA4 is available.
 */
static ngx_int_t
ngx_http_heavybag_ja4_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t  ja4;

    ngx_http_heavybag_ja4_fetch(r, &ja4);

    if (ja4.len != 0) {
        v->len = ja4.len;
        v->data = ja4.data;
        v->valid = 1;
        v->no_cacheable = 1;
        v->not_found = 0;
        return NGX_OK;
    }

    v->valid = 0;
    v->no_cacheable = 1;
    v->not_found = 1;
    return NGX_OK;
}


/* $waf_ua_is_spoofed renders one of these two static literals. */
static ngx_str_t  heavybag_bool_str[] = {
    ngx_string("0"),
    ngx_string("1"),
};


/*
 * Shared helper for the four descriptive UA getters: fetch-or-alloc ctx and
 * lazily run the descriptive parse. Returns the ctx, or NULL on alloc failure.
 */
static ngx_http_heavybag_ctx_t *
ngx_http_heavybag_ua_ctx_parsed(ngx_http_request_t *r)
{
    ngx_http_heavybag_ctx_t       *ctx;
    ngx_http_heavybag_loc_conf_t  *wlcf;

    ctx = ngx_http_heavybag_get_ctx(r);
    if (ctx == NULL) {
        return NULL;
    }

    if (!ctx->ua_parsed) {
        wlcf = ngx_http_get_module_loc_conf(r, ngx_http_heavybag_module);
        ngx_http_heavybag_ua_parse(r, wlcf, ctx);
    }

    return ctx;
}


static ngx_int_t
ngx_http_heavybag_ua_browser_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t           *s;
    ngx_http_heavybag_ctx_t  *ctx;

    ctx = ngx_http_heavybag_ua_ctx_parsed(r);
    if (ctx == NULL) {
        return NGX_ERROR;
    }

    s = ngx_http_heavybag_browser_str(ctx->ua_browser);

    v->len = s->len;
    v->data = s->data;
    v->valid = 1;
    v->no_cacheable = 1;
    v->not_found = 0;

    return NGX_OK;
}


static ngx_int_t
ngx_http_heavybag_ua_browser_version_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_heavybag_ctx_t  *ctx;

    ctx = ngx_http_heavybag_ua_ctx_parsed(r);
    if (ctx == NULL) {
        return NGX_ERROR;
    }

    /* len 0: no version token (or it was all out-of-charset bytes) -> unset */
    if (ctx->ua_version.len == 0) {
        v->valid = 0;
        v->no_cacheable = 1;
        v->not_found = 1;
        return NGX_OK;
    }

    v->len = ctx->ua_version.len;
    v->data = ctx->ua_version.data;
    v->valid = 1;
    v->no_cacheable = 1;
    v->not_found = 0;

    return NGX_OK;
}


static ngx_int_t
ngx_http_heavybag_ua_category_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t           *s;
    ngx_http_heavybag_ctx_t  *ctx;

    ctx = ngx_http_heavybag_ua_ctx_parsed(r);
    if (ctx == NULL) {
        return NGX_ERROR;
    }

    s = ngx_http_heavybag_category_str(ctx->ua_category);

    v->len = s->len;
    v->data = s->data;
    v->valid = 1;
    v->no_cacheable = 1;
    v->not_found = 0;

    return NGX_OK;
}


static ngx_int_t
ngx_http_heavybag_ua_vendor_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t           *s;
    ngx_http_heavybag_ctx_t  *ctx;

    ctx = ngx_http_heavybag_ua_ctx_parsed(r);
    if (ctx == NULL) {
        return NGX_ERROR;
    }

    s = ngx_http_heavybag_vendor_str(ctx->ua_vendor);

    v->len = s->len;
    v->data = s->data;
    v->valid = 1;
    v->no_cacheable = 1;
    v->not_found = 0;

    return NGX_OK;
}


static ngx_int_t
ngx_http_heavybag_ua_spoofed_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t                *s;
    ngx_http_heavybag_ctx_t       *ctx;
    ngx_http_heavybag_loc_conf_t  *wlcf;

    ctx = ngx_http_heavybag_get_ctx(r);
    if (ctx == NULL) {
        return NGX_ERROR;
    }

    if (!ctx->spoof_evaluated) {
        wlcf = ngx_http_get_module_loc_conf(r, ngx_http_heavybag_module);
        ngx_http_heavybag_ua_spoof_eval(r, wlcf, ctx);
    }

    s = &heavybag_bool_str[ctx->is_spoofed];

    v->len = s->len;
    v->data = s->data;
    v->valid = 1;
    v->no_cacheable = 1;
    v->not_found = 0;

    return NGX_OK;
}


static void *
ngx_http_heavybag_create_main_conf(ngx_conf_t *cf)
{
    ngx_http_heavybag_main_conf_t  *wmcf;

    wmcf = ngx_pcalloc(cf->pool, sizeof(ngx_http_heavybag_main_conf_t));
    if (wmcf == NULL) {
        return NULL;
    }

    /* pcalloc: stat_zone = NULL, nvhosts = 0 (filled in postconfiguration) */
    return wmcf;
}


static char *
ngx_http_heavybag_init_main_conf(ngx_conf_t *cf, void *conf)
{
    /* the shm zone is added in postconfiguration, once nvhosts is known */
    return NGX_CONF_OK;
}


/*
 * Status shm zone init(zone, data). Follows ngx_http_limit_req_module: the
 * `data` argument is the PREVIOUS cycle's struct on reload (non-NULL),
 * shm.exists marks a worker re-attach, and a fresh segment is slab-allocated
 * and zeroed once. zone->data is keyed deliberately, NOT off zone->data==NULL
 * (which is always NULL here): at add time it holds the main conf so this
 * callback can size the allocation; afterwards it is swapped to the struct
 * pointer that the HTTP head (wmcf->stat_zone->data) and the STREAM head
 * (its resolved zone->data) both read at runtime.
 */
static ngx_int_t
ngx_http_heavybag_stat_init_zone(ngx_shm_zone_t *shm_zone, void *data)
{
    size_t                     size;
    ngx_uint_t                 onvhosts;
    ngx_slab_pool_t           *shpool;
    ngx_http_heavybag_stat_shm_t   *sh;
    ngx_http_heavybag_stat_shm_t   *osh = data;
    ngx_http_heavybag_main_conf_t  *wmcf;

    shpool = (ngx_slab_pool_t *) shm_zone->shm.addr;

    /* reload: re-use the previous cycle's struct verbatim, stamp the reload --
     * but only if it was laid out by a build with the same layout signature */
    if (osh != NULL) {
        if (osh->layout != HEAVYBAG_STAT_SHM_LAYOUT) {
            ngx_log_error(NGX_LOG_EMERG, shm_zone->shm.log, 0,
                          "heavybag: status zone layout changed across reload; "
                          "a full restart is required for waf_status");
            return NGX_ERROR;
        }

        /* zone->data still holds THIS cycle's main conf (set at add time), so
         * the reload arm can compare the new vhost count against the segment's
         * own (stat-reload-01) */
        wmcf = shm_zone->data;

        if (osh->nvhosts == wmcf->nvhosts) {
            osh->last_reload_time = ngx_time();
            shm_zone->data = osh;
            return NGX_OK;
        }

        /*
         * The vhost count changed across the reload while nginx still matched
         * (and handed us) the old segment -- the zone size is page-aligned with
         * 4 slack pages, so adding or dropping a handful of server{} blocks
         * leaves shm.size identical and core reuses the segment. The trailing
         * per-vhost array is then the WRONG length for this cycle. The hot path
         * bounds-checks against the segment's own nvhosts, so it degrades to
         * silently DROPPING every bump aimed at a slot the old segment never
         * had -- added vhosts stay permanently at zero. The renderer sized its
         * loop from the CONFIG count instead and read past the array end; that
         * is the CWE-125 half (#1 / SV1), now independently clamped in
         * heavybag_status.c. Either way the numbers are wrong: slot k is a
         * different server{} than it was before the reload.
         *
         * Re-initialize the segment in place with the new trailing-array size
         * and reset every counter, loudly. Silently re-mapping the old slots
         * onto the new indices would FABRICATE history: slot k in the new cycle
         * is a different server{} than slot k was before, so the carried-over
         * numbers would be attributed to the wrong vhost. An honest, announced
         * reset is the only truthful option.
         *
         * Known limitation (deliberate): an EQUAL-count reload that merely
         * REORDERS server{} blocks is indistinguishable here and keeps slot
         * identity by index, so per-vhost counters follow the index, not the
         * server_name. Full server_name fingerprinting of the segment is out of
         * scope for this fix.
         *
         * Ordering note: the pool holds exactly this one allocation, so freeing
         * first guarantees the (equal-or-larger) re-allocation fits -- the zone
         * was sized from the NEW nvhosts in stat_add_zone. Old-cycle workers may
         * still bump counters through their inherited pointer until they exit;
         * those late bumps land in the reset segment at their old indices. That
         * is accounting noise bounded by the shutdown window, not corruption:
         * nothing else is ever allocated from this pool.
         */
        onvhosts = osh->nvhosts;

        size = sizeof(ngx_http_heavybag_stat_shm_t)
               + wmcf->nvhosts * sizeof(ngx_http_heavybag_stat_vhost_t);

        ngx_slab_free(shpool, osh);

        sh = ngx_slab_alloc(shpool, size);
        if (sh == NULL) {
            /* osh is already freed, so leaving shpool->data pointing at it
             * would hand a dangling pointer to any later re-attach. The reload
             * fails here and the old cycle keeps serving, but the pool must not
             * advertise a freed block. */
            shpool->data = NULL;
            ngx_log_error(NGX_LOG_EMERG, shm_zone->shm.log, 0,
                          "heavybag: cannot re-allocate the status zone for "
                          "%ui vhosts", wmcf->nvhosts);
            return NGX_ERROR;
        }

        ngx_memzero(sh, size);
        sh->layout = HEAVYBAG_STAT_SHM_LAYOUT;
        /* the counters restart from zero, so the "since" stamp must too --
         * otherwise every rate derived from start_time reads low */
        sh->start_time = ngx_time();
        sh->last_reload_time = sh->start_time;
        sh->nvhosts = wmcf->nvhosts;

        shpool->data = sh;
        shm_zone->data = sh;

        ngx_log_error(NGX_LOG_NOTICE, shm_zone->shm.log, 0,
                      "heavybag: vhost count changed (%ui -> %ui), "
                      "counters reset", onvhosts, wmcf->nvhosts);

        return NGX_OK;
    }

    /* re-attach to a persisted segment (a Windows / SysV shm can outlive the
     * process that made it): reject an incompatible layout rather than read it
     * at shifted offsets and silently corrupt every counter */
    if (shm_zone->shm.exists) {
        sh = shpool->data;
        if (sh == NULL || sh->layout != HEAVYBAG_STAT_SHM_LAYOUT) {
            ngx_log_error(NGX_LOG_EMERG, shm_zone->shm.log, 0,
                          "heavybag: status zone layout changed or stale on "
                          "re-attach; a full restart is required for waf_status");
            return NGX_ERROR;
        }
        shm_zone->data = sh;
        return NGX_OK;
    }

    /* fresh segment: shm_zone->data still holds the main conf (set at add) */
    wmcf = shm_zone->data;

    size = sizeof(ngx_http_heavybag_stat_shm_t)
           + wmcf->nvhosts * sizeof(ngx_http_heavybag_stat_vhost_t);

    sh = ngx_slab_alloc(shpool, size);
    if (sh == NULL) {
        ngx_log_error(NGX_LOG_EMERG, shm_zone->shm.log, 0,
                      "heavybag: cannot allocate status zone");
        return NGX_ERROR;
    }

    ngx_memzero(sh, size);
    sh->layout = HEAVYBAG_STAT_SHM_LAYOUT;
    sh->start_time = ngx_time();
    sh->last_reload_time = sh->start_time;
    sh->nvhosts = wmcf->nvhosts;

    shpool->data = sh;
    shm_zone->data = sh;

    return NGX_OK;
}


/*
 * Add the always-on "waf_status" shm zone, sized from the fixed counter
 * struct plus the per-vhost array (nvhosts, set by the vhost walk just
 * before this). The multiply-then-add is integer-overflow guarded. The
 * STREAM head re-resolves the same name+tag with size 0 (no init). A few
 * extra pages cover the ngx_slab_pool_t header + page bookkeeping that core
 * overlays on every shm zone.
 */
static ngx_int_t
ngx_http_heavybag_stat_add_zone(ngx_conf_t *cf)
{
    size_t                     size;
    ngx_str_t                  name = ngx_string("waf_status");
    ngx_shm_zone_t            *zone;
    ngx_http_heavybag_main_conf_t  *wmcf;

    wmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_heavybag_module);

    if (wmcf->nvhosts
        > (NGX_MAX_SIZE_T_VALUE - sizeof(ngx_http_heavybag_stat_shm_t))
          / sizeof(ngx_http_heavybag_stat_vhost_t))
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "heavybag: too many server blocks for the status zone");
        return NGX_ERROR;
    }

    size = sizeof(ngx_http_heavybag_stat_shm_t)
           + wmcf->nvhosts * sizeof(ngx_http_heavybag_stat_vhost_t);

    size = ngx_align(size + 4 * ngx_pagesize, ngx_pagesize);

    zone = ngx_shared_memory_add(cf, &name, size, &ngx_http_heavybag_module);
    if (zone == NULL) {
        return NGX_ERROR;
    }

    zone->init = ngx_http_heavybag_stat_init_zone;
    zone->data = wmcf;   /* init reads nvhosts, then swaps in the struct ptr */

    wmcf->stat_zone = zone;

    return NGX_OK;
}


/*
 * Walk every configured server{} and assign it a sequential per-vhost stat
 * slot (0..nvhosts-1), storing the final count in the main conf. MUST run
 * before ngx_http_heavybag_stat_add_zone, because nvhosts sizes the zone. The WAF
 * srv conf is reached through the core server conf's module context.
 */
static ngx_int_t
ngx_http_heavybag_stat_assign_vhosts(ngx_conf_t *cf)
{
    ngx_uint_t                   i;
    ngx_http_core_srv_conf_t   **cscfp;
    ngx_http_core_main_conf_t   *cmcf;
    ngx_http_heavybag_srv_conf_t     *wscf;
    ngx_http_heavybag_main_conf_t    *wmcf;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    wmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_heavybag_module);

    cscfp = cmcf->servers.elts;

    for (i = 0; i < cmcf->servers.nelts; i++) {
        wscf = cscfp[i]->ctx->srv_conf[ngx_http_heavybag_module.ctx_index];
        wscf->stat_index = i;
    }

    wmcf->nvhosts = cmcf->servers.nelts;

    return NGX_OK;
}


#if (NGX_HTTP_SSL) && defined(SSL_CLIENT_HELLO_SUCCESS)

/*
 * client_hello callback (wrapper-chain, partner-selected Option 5). Compute the
 * JA4 off the raw ClientHello and stash it on the SSL connection, then chain to
 * nginx's own ngx_ssl_client_hello_callback so SNI cert selection runs
 * unchanged. Covers TCP-TLS and QUIC from this one hook.
 *
 * NULL-guard (inspector C2): nginx's callback unconditionally dereferences the
 * arg it fetches from SSL_CTX ex-data; if that arg was never set on this CTX,
 * chaining would crash. So we chain only when the arg is present, otherwise we
 * return SUCCESS and let the handshake proceed. JA4 failure is always non-fatal.
 */
static int
ngx_http_heavybag_ja4_client_hello_cb(ngx_ssl_conn_t *ssl_conn, int *ad, void *arg)
{
    ngx_str_t         *ja4;
    ngx_connection_t  *c;

    c = ngx_ssl_get_connection(ssl_conn);

    if (c != NULL && ngx_http_heavybag_ja4_ssl_index >= 0) {
        ja4 = ngx_palloc(c->pool, sizeof(ngx_str_t));
        if (ja4 != NULL
            && ngx_http_heavybag_ja4_compute(ssl_conn, c->pool, ja4) == NGX_OK)
        {
            (void) SSL_set_ex_data(ssl_conn, ngx_http_heavybag_ja4_ssl_index, ja4);
        }
    }

    if (SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl_conn),
                            ngx_ssl_client_hello_arg_index)
        == NULL)
    {
        return SSL_CLIENT_HELLO_SUCCESS;
    }

    return ngx_ssl_client_hello_callback(ssl_conn, ad, NULL);
}


/*
 * Allocate the JA4 SSL ex-data index (once) and install the wrapper callback on
 * every server SSL_CTX that nginx has already armed with its own client_hello
 * arg. Runs in postconfiguration, AFTER ngx_http_ssl_module's merge created the
 * contexts and set the arg ex-data, so the wrapper always has a valid chain
 * target. Contexts with no arg (no ssl{} on that server) are left untouched.
 */
static ngx_int_t
ngx_http_heavybag_ja4_init(ngx_conf_t *cf)
{
    ngx_uint_t                   i;
    SSL_CTX                     *ctx;
    ngx_http_ssl_srv_conf_t     *sscf;
    ngx_http_core_srv_conf_t   **cscfp;
    ngx_http_core_main_conf_t   *cmcf;

    if (ngx_http_heavybag_ja4_ssl_index < 0) {
        ngx_http_heavybag_ja4_ssl_index =
            SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
        if (ngx_http_heavybag_ja4_ssl_index < 0) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "heavybag: cannot allocate JA4 SSL ex-data index");
            return NGX_ERROR;
        }
    }

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    cscfp = cmcf->servers.elts;

    for (i = 0; i < cmcf->servers.nelts; i++) {
        sscf = cscfp[i]->ctx->srv_conf[ngx_http_ssl_module.ctx_index];

        if (sscf == NULL || sscf->ssl.ctx == NULL) {
            continue;
        }

        ctx = sscf->ssl.ctx;

        if (SSL_CTX_get_ex_data(ctx, ngx_ssl_client_hello_arg_index) == NULL) {
            continue;   /* nginx armed no client_hello arg here -> do not hook */
        }

        SSL_CTX_set_client_hello_cb(ctx, ngx_http_heavybag_ja4_client_hello_cb,
                                    NULL);
    }

    return NGX_OK;
}

#endif /* NGX_HTTP_SSL && SSL_CLIENT_HELLO_SUCCESS */


/*
 * Module postconfiguration: register the POST_READ and PREACCESS phase
 * handlers, install the Apache header/error-page spoof filters, assign each
 * server{} a per-vhost counter slot and add the status shm zone, and (when
 * built with SSL) install the JA4 client_hello hook on every server SSL_CTX.
 */
static ngx_int_t
ngx_http_heavybag_postconfiguration(ngx_conf_t *cf)
{
    ngx_http_handler_pt        *h;
    ngx_http_core_main_conf_t  *cmcf;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_POST_READ_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_heavybag_postread_handler;

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_PREACCESS_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_heavybag_preaccess_handler;

    /* Apache header + error-page spoofing filters */
    if (ngx_http_heavybag_spoof_init(cf) != NGX_OK) {
        return NGX_ERROR;
    }

    /* opt-in X-WAF-Reason header filter (waf_reason_header on); prepends onto
     * the chain above so each filter keeps its own saved next pointer. */
    ngx_http_heavybag_next_reason_filter = ngx_http_top_header_filter;
    ngx_http_top_header_filter = ngx_http_heavybag_reason_header_filter;

    /* assign each server{} a per-vhost counter slot (this sizes the zone) */
    if (ngx_http_heavybag_stat_assign_vhosts(cf) != NGX_OK) {
        return NGX_ERROR;
    }

    /* add the always-on lock-free status zone, now that nvhosts is known */
    if (ngx_http_heavybag_stat_add_zone(cf) != NGX_OK) {
        return NGX_ERROR;
    }

#if (NGX_HTTP_SSL) && defined(SSL_CLIENT_HELLO_SUCCESS)
    /* install the JA4 client_hello wrapper on every server SSL_CTX (runs after
     * the ssl module's merge has created the contexts + armed its own arg) */
    if (ngx_http_heavybag_ja4_init(cf) != NGX_OK) {
        return NGX_ERROR;
    }
#endif

    return NGX_OK;
}


/*
 * X-WAF-Reason header filter: when waf_reason_header is on for the location,
 * stamp the request's WAF verdict token onto the MAIN response (subrequests
 * pass through). OFF by default -- production must never disclose which rule
 * matched; the replay/test harness turns it on to read each request's verdict
 * on the wire. ctx may be absent (waf off, or no verdict resolved), in which
 * case ctx->reason is zero -> "none".
 */
static ngx_int_t
ngx_http_heavybag_reason_header_filter(ngx_http_request_t *r)
{
    ngx_table_elt_t          *h;
    ngx_http_heavybag_ctx_t       *ctx;
    ngx_http_heavybag_loc_conf_t  *wlcf;
    ngx_http_heavybag_reason_e     reason;

    wlcf = ngx_http_get_module_loc_conf(r, ngx_http_heavybag_module);

    if (!wlcf->reason_header || r != r->main) {
        return ngx_http_heavybag_next_reason_filter(r);
    }

    ctx = ngx_http_get_module_ctx(r, ngx_http_heavybag_module);
    reason = (ctx != NULL) ? ctx->reason : HEAVYBAG_REASON_NONE;

    h = ngx_list_push(&r->headers_out.headers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    h->hash = 1;
    h->next = NULL;
    ngx_str_set(&h->key, "X-WAF-Reason");
    h->value = ngx_http_heavybag_reason_str[reason];

    return ngx_http_heavybag_next_reason_filter(r);
}
