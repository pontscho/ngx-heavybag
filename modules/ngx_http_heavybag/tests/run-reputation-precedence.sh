#!/usr/bin/env bash
#
# run-reputation-precedence.sh - deep-fuzz reputation_check verdict precedence
#
# The QA-campaign critic's "un-probed reputation verdict-precedence" surface.
# reputation_check() (heavybag_reputation.c) is first-match-wins; every prior
# test was single-source. This harness builds COLLISIONS (one IP matching
# multiple sources) and asserts the documented order, each backed by
# single-source CONTROLS proving the lower-priority source fires alone:
#
#   allowlist > blocklist > flag(bit) > ASN > block_cc      (+ geo-whitelist)
#
# The VB block covers waf_geo_whitelist_verified_bot: the HTTP-side lift of a
# GEO_WHITELIST verdict for a CIDR-verified crawler (it sits right after
# reputation_check, so this precedence harness is where it is observable), and
# asserts that earlier reputation denies (flag) and later stages (args) still win.
#
# The RD block covers waf_verified_bot_rdns, the forward-confirmed reverse DNS
# fallback of that lift: a loopback fake DNS responder (tests/fake-dns.py,
# python3 stdlib, OS-chosen port templated into the conf's `resolver`) serves
# PTR / A records from a table, drops the timeout names and logs every query,
# so the block asserts verdicts, counters, DNS query counts (cache hits issue
# none), the async suspend/resume (counted once), timeouts, internal redirects
# and client aborts mid-lookup (no crash, worker pid unchanged), a post_action
# internal redirect while a lookup is pending (stale resolver handler on a NULL
# / new module ctx; the hop parks on fake-dns.py's loopback TCP blackhole),
# the single PTR+forward deadline (DELAY names), v4-mapped clients, and that
# a flood of never-confirming addresses cannot evict CONFIRMED cache entries.
#
# Drives heavybag-repprec-test.conf over the HTTP PREACCESS path (waf_trusted_
# proxy + spoofed XFF inject the client IP; X-WAF-Reason exposes ctx->reason).
# reputation_check is shared verbatim by the mail + stream heads.
#
# Geo-centric: the whole suite needs geodb/location.db + the geolookup.c oracle.
# Absent or drifted -> exit 2 (CTest SKIPPED), never a false failure.
# Exit 0 = every assertion passed and the error log is clean.

set -u

ROOT=${HEAVYBAG_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}
SBX=$ROOT/sandbox
NGINX=$SBX/sbin/nginx
TESTS=$ROOT/modules/ngx_http_heavybag/tests
SRC_CONF=$TESTS/heavybag-repprec-test.conf
GEODB=$ROOT/geodb/location.db
ELOG=$SBX/logs/error-repprec.log
HTML=$SBX/html

HB_RENDER_DIR=$TESTS/corpus/.render
mkdir -p "$HB_RENDER_DIR"
CONF=$HB_RENDER_DIR/heavybag-repprec-test.conf

# --- RD block: loopback fake DNS responder (tests/fake-dns.py) ---------------
# Answers PTR / A from rd-dns.table, drops the DROP names (timeout cases) and
# logs every query to rd-dns.log so the RD assertions can count DNS queries per
# name. Bound to 127.0.0.1 on an OS-chosen free port, published via a port
# file and templated into the conf's `resolver` line. No python3 -> the RD
# block is skipped (the conf still needs SOME port to pass nginx -t).
DNS_TABLE=$HB_RENDER_DIR/rd-dns.table
DNS_LOG=$HB_RENDER_DIR/rd-dns.log
DNS_PORTF=$HB_RENDER_DIR/rd-dns.port
DNS_PID=""
DNS_PORT=9
cat > "$DNS_TABLE" <<'EOF'
# RD-1/2: genuine crawler -> confirmed
PTR   66.249.66.10  crawl-66-249-66-10.googlebot.com
A     crawl-66-249-66-10.googlebot.com  66.249.66.10
# RD-3: PTR in googlebot.com, but A points elsewhere (spoofed PTR)
PTR   66.249.66.11  crawl-66-249-66-11.googlebot.com
A     crawl-66-249-66-11.googlebot.com  66.249.66.99
# RD-4a: suffix boundary -- evilgooglebot.com is NOT googlebot.com (A would match)
PTR   66.249.66.12  crawl.evilgooglebot.com
A     crawl.evilgooglebot.com  66.249.66.12
# RD-4b: googlebot.com only as an inner label
PTR   66.249.66.13  googlebot.com.evil.example
A     googlebot.com.evil.example  66.249.66.13
# RD-5: valid FCrDNS, probed with a browser UA first (must not resolve)
PTR   66.249.66.14  crawl-66-249-66-14.googlebot.com
A     crawl-66-249-66-14.googlebot.com  66.249.66.14
# RD-6: PTR query dropped -> resolver_timeout
DROP  66.249.66.15
# RD-7: valid, but probed on the flag-off location
PTR   66.249.66.16  crawl-66-249-66-16.googlebot.com
A     crawl-66-249-66-16.googlebot.com  66.249.66.16
# RD-c: CIDR list present, IP outside it -> rDNS fallback
PTR   66.249.66.17  crawl-66-249-66-17.googlebot.com
A     crawl-66-249-66-17.googlebot.com  66.249.66.17
# RD-a: ai_crawler class
PTR   66.249.66.18  crawler-18.aibot.example
A     crawler-18.aibot.example  66.249.66.18
# RD-9a: client aborts while the PTR lookup is pending
DROP  66.249.66.19
# RD-9b: client aborts while the forward lookup is pending
PTR   66.249.66.20  crawl-66-249-66-20.googlebot.com
DROP  crawl-66-249-66-20.googlebot.com
# RD-x: second configured suffix (google.com), case-insensitive + trailing dot
PTR   66.249.66.21  Rate-Limited-Proxy-66-249-66-21.GOOGLE.com.
A     rate-limited-proxy-66-249-66-21.google.com  66.249.66.21
# RD-p: concurrent requests from one new address
PTR   66.249.66.22  crawl-66-249-66-22.googlebot.com
A     crawl-66-249-66-22.googlebot.com  66.249.66.22
# RD-r: first seen on an internal-redirect hop
PTR   66.249.66.23  crawl-66-249-66-23.googlebot.com
A     crawl-66-249-66-23.googlebot.com  66.249.66.23
# RD-PA: post_action internal redirect while the PTR lookup is pending
DROP  66.249.66.24
DROP  66.249.66.25
# RD-d: overall deadline -- PTR answered late, forward lookup dropped
PTR   66.249.66.26  crawl-66-249-66-26.googlebot.com
DELAY 66.249.66.26  1.5
DROP  crawl-66-249-66-26.googlebot.com
# RD-PA follow-up: a fresh address verifies after the post_action hops
PTR   66.249.66.27  crawl-66-249-66-27.googlebot.com
A     crawl-66-249-66-27.googlebot.com  66.249.66.27
EOF
: > "$DNS_LOG"
rm -f "$DNS_PORTF"
# loopback TCP blackhole (never accepts) for the RD-PA post_action hop's
# upstream; port 9 (discard, normally closed) when python3 is missing
BH_PORTF=$HB_RENDER_DIR/rd-bh.port
BH_PORT=9
rm -f "$BH_PORTF"
if command -v python3 >/dev/null 2>&1; then
    python3 -I "$TESTS/fake-dns.py" --port 0 --port-file "$DNS_PORTF" \
        --table "$DNS_TABLE" --log "$DNS_LOG" --blackhole-port-file "$BH_PORTF" &
    DNS_PID=$!
    for _ in $(seq 1 50); do [ -s "$DNS_PORTF" ] && break; sleep 0.1; done
    [ -s "$DNS_PORTF" ] && DNS_PORT=$(cat "$DNS_PORTF")
    [ -s "$BH_PORTF" ] && BH_PORT=$(cat "$BH_PORTF")
fi
sed -e "s#@HB_ROOT@#$ROOT#g" -e "s#@HB_DNS_PORT@#$DNS_PORT#g" \
    -e "s#@HB_BH_PORT@#$BH_PORT#g" "$SRC_CONF" > "$CONF"

LOCS="base cg cg2 ca ca2 ca3 cf cf2 r1 r2 r3 r4 r5 r6a r6b r8 vb1 vb0 vba vbf vbfc vbu vbuc rd1 rd0 rdc rda"

# verified-crawler CIDR fixtures for the VB (waf_geo_whitelist_verified_bot)
# block, written into the gitignored render dir before nginx -t reads them.
# 66.249.64.0/19 is Google's published Googlebot range (public data).
printf '66.249.64.0/19\n' > "$HB_RENDER_DIR/vb-google.cidr"
printf '8.8.8.8/32\n'     > "$HB_RENDER_DIR/vb-anycast.cidr"
printf '10.0.0.0/8\n'     > "$HB_RENDER_DIR/vb-private.cidr"
STAT=http://127.0.0.1:28702/waf/stat
UA_GBOT='Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'
UA_BROWSER='Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0'

pass=0; fail=0
ok()  { echo "  PASS: $1"; pass=$((pass+1)); }
bad() { echo "  FAIL: $1"; fail=$((fail+1)); }

cleanup() {
    "$NGINX" -p "$SBX/" -c "$CONF" -s stop 2>/dev/null || true
    local pf="$SBX/logs/nginx-repprec.pid"
    [ -f "$pf" ] && kill "$(cat "$pf")" 2>/dev/null || true
    for n in $LOCS; do rm -f "$HTML/p-$n"; done
}
stop_dns() { [ -n "$DNS_PID" ] && kill "$DNS_PID" 2>/dev/null; wait "$DNS_PID" 2>/dev/null; DNS_PID=""; }
trap 'cleanup; stop_dns' EXIT

# probe location p-<name> with an injected XFF client IP; echo "CODE REASON".
rp() {
    curl -s -o /dev/null -D - -H "X-Forwarded-For: $2" \
        "http://127.0.0.1:28701/p-$1" 2>/dev/null | tr -d '\r' \
        | awk 'BEGIN{c="?";r="none"} /^HTTP\//{c=$2} tolower($1)=="x-waf-reason:"{r=$2} END{print c" "r}'
}
# chk DESC NAME IP WANT_CODE WANT_REASON
chk() {
    local code reason
    read -r code reason <<<"$(rp "$2" "$3")"
    if [ "$code" = "$4" ] && [ "$reason" = "$5" ]; then
        ok "$1 -> $code/$reason"
    else
        bad "$1 -> got $code/$reason (want $4/$5)"
    fi
}
# rpu: like rp, plus an explicit User-Agent ($3) and an optional query ($4).
rpu() {
    curl -s -m 15 -o /dev/null -D - -H "X-Forwarded-For: $2" -A "$3" \
        "http://127.0.0.1:28701/p-$1${4:+?$4}" 2>/dev/null | tr -d '\r' \
        | awk 'BEGIN{c="?";r="none"} /^HTTP\//{c=$2} tolower($1)=="x-waf-reason:"{r=$2} END{print c" "r}'
}
# chku DESC NAME IP UA WANT_CODE WANT_REASON [QUERY]
chku() {
    local code reason
    read -r code reason <<<"$(rpu "$2" "$3" "$4" "${7:-}")"
    if [ "$code" = "$5" ] && [ "$reason" = "$6" ]; then
        ok "$1 -> $code/$reason"
    else
        bad "$1 -> got $code/$reason (want $5/$6)"
    fi
}
# plain-format status counter ("key value"); 0 when absent
getcnt() { curl -s "$STAT/plain" | awk -v k="$1" '$1==k{print $2; f=1} END{if(!f)print 0}'; }
assert_delta() { # DESC before after want
    local d=$(( $3 - $2 ))
    if [ "$d" -eq "$4" ]; then ok "$1 (+$d)"; else bad "$1: want +$4 got +$d ($2 -> $3)"; fi
}

echo "=== WAF reputation verdict-precedence deep-fuzz harness ==="

# --- geodb + oracle ground-truth gate (whole suite is geo-centric) ----------
if [ ! -f "$GEODB" ] || ! cc -O2 -o "$HB_RENDER_DIR/geolookup-rp" "$ROOT/reference/geolookup.c" 2>/dev/null; then
    echo "  geodb/oracle unavailable -> SKIP (precedence suite needs the geo DB)"; exit 2
fi
RD_IPS=$(seq -f '66.249.66.%g' 10 27)
gl=$({ printf '185.177.72.1\n8.8.8.8\n185.220.101.1\n66.249.66.1\n10.1.2.3\n'; printf '%s\n' $RD_IPS; } \
     | "$HB_RENDER_DIR/geolookup-rp" "$GEODB" 2>/dev/null)
echo "  oracle ground-truth:"; printf '%s\n' "$gl" | sed 's/^/    /'
gt() { printf '%s\n' "$gl" | awk -v ip="$1" -v f="$2" '$1==ip{print $f}'; }
fr_ok=0; us_ok=0; de_ok=0; gb_ok=0; nr_ok=0
[ "$(gt 185.177.72.1 2)" = FR ] && [ "$(gt 185.177.72.1 3)" = 211590 ] && fr_ok=1
[ "$(gt 8.8.8.8 2)" = US ] && [ "$(gt 8.8.8.8 3)" = 15169 ] && us_ok=1
[ "$(gt 185.220.101.1 2)" = DE ] && [ "$(gt 185.220.101.1 3)" = 60729 ] && de_ok=1
[ "$(gt 66.249.66.1 2)" = US ] && [ "$(gt 66.249.66.1 4)" = 0x0000 ] && gb_ok=1
[ "$(gt 10.1.2.3 3)" = 0 ] && [ "$(gt 10.1.2.3 2)" != HU ] && nr_ok=1
if [ "$fr_ok" -ne 1 ] || [ "$us_ok" -ne 1 ] || [ "$de_ok" -ne 1 ] \
   || [ "$gb_ok" -ne 1 ] || [ "$nr_ok" -ne 1 ]; then
    echo "  oracle ground-truth drifted from the baked conf -> SKIP"; exit 2
fi
# RD probes must all be geo-whitelist misses (US, no flag bit) to be meaningful
rd_geo_ok=1
for ip in $RD_IPS; do
    [ "$(gt "$ip" 2)" = US ] && [ "$(gt "$ip" 4)" = 0x0000 ] || rd_geo_ok=0
done

# --- backing files (served in place -> no try_files redirect clearing ctx) --
for n in $LOCS; do echo precedence-probe > "$HTML/p-$n"; done

# --- nginx -t + [security] zero-proxy_pass invariant ------------------------
"$NGINX" -p "$SBX/" -c "$CONF" -t || { echo "CONFIG TEST FAILED"; exit 2; }
np=$(grep -cE '^[[:space:]]*proxy_pass' "$CONF")
[ "$np" -eq 0 ] && ok "conf has zero proxy_pass directives (no off-box egress)" \
    || bad "conf has $np proxy_pass directive(s) -- egress risk"
nm=$(grep -E '^[[:space:]]*memcached_pass' "$CONF" | grep -cvE 'memcached_pass[[:space:]]+127\.0\.0\.1:[0-9]+;')
[ "$nm" -eq 0 ] && ok "every memcached_pass targets the loopback blackhole" \
    || bad "conf has $nm non-loopback memcached_pass directive(s) -- egress risk"

# --- start ------------------------------------------------------------------
cleanup 2>/dev/null; sleep 1
for n in $LOCS; do echo precedence-probe > "$HTML/p-$n"; done   # cleanup removed them
: > "$ELOG" 2>/dev/null || true
"$NGINX" -p "$SBX/" -c "$CONF" || { echo "nginx failed to start"; exit 2; }
sleep 1
read -r bc br <<<"$(rp base 8.8.8.8)"
[ "$bc" != "?" ] || { echo "repprec vhost not reachable"; exit 2; }
ok "repprec-nginx up (base vhost answers: $bc/$br)"

echo
echo "================  baseline + single-source CONTROLS  ================"
chk "baseline: unblocked IP -> allowed"            base 8.8.8.8      200 none
chk "control geo US fires (8.8.8.8)"               cg   8.8.8.8      403 geo
chk "control geo FR fires (185.177.72.1)"          cg2  185.177.72.1 403 geo
chk "control asn 15169 fires (8.8.8.8)"            ca   8.8.8.8      403 asn
chk "control asn 211590 fires (185.177.72.1)"      ca2  185.177.72.1 403 asn
chk "control asn 60729 fires (185.220.101.1)"      ca3  185.220.101.1 403 asn
chk "control flag anycast fires (8.8.8.8)"         cf   8.8.8.8      403 flag
chk "control flag anon-proxy fires (185.220.101.1)" cf2 185.220.101.1 403 flag

echo
echo "================  COLLISIONS: precedence order  ================"
chk "R1 allowlist > blocklist (same IP both lists)" r1  185.177.72.1 200 allowlist
chk "R2 blocklist > flag+asn+geo (all 4 match)"     r2  8.8.8.8      403 blocklist
chk "R3 flag > asn (anycast + AS15169)"             r3  8.8.8.8      403 flag
chk "R4 flag > block_cc (anycast + US)"             r4  8.8.8.8      403 flag
chk "R5 asn > block_cc (AS211590 + FR, no flag)"    r5  185.177.72.1 403 asn
chk "R6a geo-whitelist control (US found, not HU)"  r6a 8.8.8.8      404 geo_whitelist
chk "R6b blocklist > geo-whitelist"                 r6b 8.8.8.8      403 blocklist
chk "R8 flag(anon-proxy) > asn (AS60729)"           r8  185.220.101.1 403 flag

echo
echo "================  VB: waf_geo_whitelist_verified_bot  ================"
GB=66.249.66.1
b_vb=$(getcnt http_verified_bot_geo_bypass)
b_gw=$(getcnt http_blocked_geo_whitelist)
b_al=$(getcnt http_allowed)
chku "VB-a Googlebot in verified range, US not whitelisted -> lifted" vb1 "$GB" "$UA_GBOT" 200 verified_bot
assert_delta "VB-a http_verified_bot_geo_bypass counted"  "$b_vb" "$(getcnt http_verified_bot_geo_bypass)" 1
assert_delta "VB-a counted as allowed"                     "$b_al" "$(getcnt http_allowed)" 1
assert_delta "VB-a no geo_whitelist block counted"         "$b_gw" "$(getcnt http_blocked_geo_whitelist)" 0

b_vb=$(getcnt http_verified_bot_geo_bypass)
chku "VB-b Googlebot UA outside verified range -> still 404"   vb1 8.8.8.8 "$UA_GBOT"    404 geo_whitelist
chku "VB-c browser UA from verified range -> still 404"        vb1 "$GB"   "$UA_BROWSER" 404 geo_whitelist
chku "VB-c' curl UA from verified range -> still 404"          vb1 "$GB"   "curl/8.5.0"  404 geo_whitelist
chku "VB-d flag off (default) -> 404"                          vb0 "$GB"   "$UA_GBOT"    404 geo_whitelist
assert_delta "VB-b/c/d bump no bypass counter"             "$b_vb" "$(getcnt http_verified_bot_geo_bypass)" 0

chku "VB-e args stage still runs on a lifted request -> 403 args" vba "$GB" "$UA_GBOT" 403 args "id=1%20union%20select%202"
chku "VB-e control: same location, clean query -> verified_bot"   vba "$GB" "$UA_GBOT" 200 verified_bot "q=hello"
chku "VB-f flag (anycast) beats the bypass -> 403 flag"           vbf  8.8.8.8 "$UA_GBOT" 403 flag
chku "VB-f control: no flag block, same IP+UA -> verified_bot"    vbfc 8.8.8.8 "$UA_GBOT" 200 verified_bot
chku "VB-u no geo record + flag_block unknown -> not lifted"      vbu  10.1.2.3 "$UA_GBOT" 404 geo_whitelist
chku "VB-u control: no record, no unknown token -> verified_bot"  vbuc 10.1.2.3 "$UA_GBOT" 200 verified_bot
# VB-m an IPv4-mapped IPv6 client (dual-stack listener / v6 XFF) must verify
# exactly like the plain IPv4 form: ngx_cidr_match folds ::ffff:a.b.c.d
chku "VB-m v4-mapped ::ffff:66.249.66.1 in verified range -> lifted" vb1 "::ffff:$GB" "$UA_GBOT" 200 verified_bot

# the counter is exported in all three status formats
curl -s "$STAT/plain" | grep -q '^http_verified_bot_geo_bypass [0-9]' \
    && ok "status plain: http_verified_bot_geo_bypass" || bad "status plain missing http_verified_bot_geo_bypass"
curl -s "$STAT/json" | jq -e '.http.verified_bot_geo_bypass >= 1' >/dev/null 2>&1 \
    && ok "status json: .http.verified_bot_geo_bypass >= 1" || bad "status json missing/zero .http.verified_bot_geo_bypass"
curl -s "$STAT/json" | jq -e . >/dev/null 2>&1 \
    && ok "status json still parses" || bad "status json broken"
curl -s "$STAT/prometheus" | grep -q '^heavybag_http_verified_bot_geo_bypass_total [0-9]' \
    && ok "status prometheus: heavybag_http_verified_bot_geo_bypass_total" || bad "status prometheus missing heavybag_http_verified_bot_geo_bypass_total"

echo
echo "================  RD: waf_verified_bot_rdns (FCrDNS)  ================"
# DNS queries seen by fake-dns.py for one exact owner name
qcount() { awk -v n="$1" '$2==n{c++} END{print c+0}' "$DNS_LOG"; }
rev4() { awk -F. '{print $4"."$3"."$2"."$1".in-addr.arpa"}' <<<"$1"; }
# the worker's pid: a crash would make the master respawn a new one
wpid() { pgrep -P "$(cat "$SBX/logs/nginx-repprec.pid" 2>/dev/null)" 2>/dev/null | head -1; }

if [ -z "$DNS_PID" ] || [ "$DNS_PORT" = 9 ]; then
    echo "  python3 / fake-dns.py unavailable -> RD block SKIPPED"
elif [ "$rd_geo_ok" -ne 1 ]; then
    echo "  RD probe IPs not US/no-flag in this geo DB -> RD block SKIPPED"
else
    UA_GPT='Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.1; +https://openai.com/gptbot'
    w0=$(wpid)

    # RD-1 genuine crawler, no CIDR list for the class -> lifted via FCrDNS;
    # one request that suspended and resumed must be counted exactly once
    b_lk=$(getcnt http_rdns_lookups); b_ve=$(getcnt http_rdns_verified)
    b_ch=$(getcnt http_rdns_cache_hits); b_fa=$(getcnt http_rdns_failed)
    b_vb=$(getcnt http_verified_bot_geo_bypass); b_rq=$(getcnt http_requests_total)
    b_al=$(getcnt http_allowed); b_gw=$(getcnt http_blocked_geo_whitelist)
    chku "RD-1 Googlebot, PTR+A confirm (no CIDR list) -> lifted" rd1 66.249.66.10 "$UA_GBOT" 200 verified_bot
    assert_delta "RD-1 http_rdns_lookups"               "$b_lk" "$(getcnt http_rdns_lookups)" 1
    assert_delta "RD-1 http_rdns_verified"              "$b_ve" "$(getcnt http_rdns_verified)" 1
    assert_delta "RD-1 http_rdns_failed unchanged"      "$b_fa" "$(getcnt http_rdns_failed)" 0
    assert_delta "RD-1 http_verified_bot_geo_bypass"    "$b_vb" "$(getcnt http_verified_bot_geo_bypass)" 1
    assert_delta "RD-1 suspended request counted once (requests_total)" "$b_rq" "$(getcnt http_requests_total)" 1
    assert_delta "RD-1 counted once as allowed"         "$b_al" "$(getcnt http_allowed)" 1
    assert_delta "RD-1 no geo_whitelist block"          "$b_gw" "$(getcnt http_blocked_geo_whitelist)" 0
    q_ptr=$(qcount "$(rev4 66.249.66.10)"); q_a=$(qcount crawl-66-249-66-10.googlebot.com)
    [ "$q_ptr" -eq 1 ] && [ "$q_a" -eq 1 ] && ok "RD-1 exactly one PTR + one A query" \
        || bad "RD-1 DNS queries: PTR=$q_ptr A=$q_a (want 1/1)"

    # RD-2 repeat after the resolver's own 1s cache expired -> waf_rdns_cache hit
    sleep 1.5
    b_lk=$(getcnt http_rdns_lookups); b_ch=$(getcnt http_rdns_cache_hits)
    chku "RD-2 repeat -> still lifted"                   rd1 66.249.66.10 "$UA_GBOT" 200 verified_bot
    assert_delta "RD-2 http_rdns_cache_hits"             "$b_ch" "$(getcnt http_rdns_cache_hits)" 1
    assert_delta "RD-2 no new lookup"                    "$b_lk" "$(getcnt http_rdns_lookups)" 0
    q2=$(qcount "$(rev4 66.249.66.10)")
    [ "$q2" -eq "$q_ptr" ] && ok "RD-2 served from cache: DNS query count unchanged ($q2)" \
        || bad "RD-2 DNS PTR count moved $q_ptr -> $q2"

    # RD-3 PTR in googlebot.com but A points elsewhere -> 404, failed++, INFO line
    b_fa=$(getcnt http_rdns_failed); b_vb=$(getcnt http_verified_bot_geo_bypass)
    chku "RD-3 PTR ok, A mismatch (spoofed PTR) -> 404"  rd1 66.249.66.11 "$UA_GBOT" 404 geo_whitelist
    assert_delta "RD-3 http_rdns_failed"                 "$b_fa" "$(getcnt http_rdns_failed)" 1
    assert_delta "RD-3 no bypass"                        "$b_vb" "$(getcnt http_verified_bot_geo_bypass)" 0
    grep -q 'rdns forward-confirm failed: 66.249.66.11 has PTR "crawl-66-249-66-11.googlebot.com"' "$ELOG" \
        && ok "RD-3 forward-confirm failure logged at info" || bad "RD-3 no forward-confirm INFO line"
    b_ch=$(getcnt http_rdns_cache_hits)
    chku "RD-3' repeat -> negative cache, still 404"     rd1 66.249.66.11 "$UA_GBOT" 404 geo_whitelist
    assert_delta "RD-3' negative served from cache"      "$b_ch" "$(getcnt http_rdns_cache_hits)" 1
    [ "$(qcount "$(rev4 66.249.66.11)")" -eq 1 ] && ok "RD-3' no second PTR query" \
        || bad "RD-3' PTR re-queried ($(qcount "$(rev4 66.249.66.11)"))"

    # RD-4 suffix label boundary: no forward query is even issued
    chku "RD-4a PTR evilgooglebot.com (no label boundary) -> 404" rd1 66.249.66.12 "$UA_GBOT" 404 geo_whitelist
    [ "$(qcount crawl.evilgooglebot.com)" -eq 0 ] && ok "RD-4a no forward query for a non-matching PTR" \
        || bad "RD-4a forward query issued for crawl.evilgooglebot.com"
    chku "RD-4b PTR googlebot.com.evil.example -> 404"   rd1 66.249.66.13 "$UA_GBOT" 404 geo_whitelist

    # RD-5 browser UA: rDNS never runs (no DNS query), then the crawler control
    b_lk=$(getcnt http_rdns_lookups)
    chku "RD-5 browser UA from a FCrDNS-valid IP -> 404" rd1 66.249.66.14 "$UA_BROWSER" 404 geo_whitelist
    assert_delta "RD-5 no lookup for a browser UA"       "$b_lk" "$(getcnt http_rdns_lookups)" 0
    [ "$(qcount "$(rev4 66.249.66.14)")" -eq 0 ] && ok "RD-5 no DNS query issued" \
        || bad "RD-5 DNS query issued for a browser UA"
    chku "RD-5 control: Googlebot UA, same IP -> lifted" rd1 66.249.66.14 "$UA_GBOT" 200 verified_bot

    # RD-6 PTR dropped -> resolver_timeout (2s), 404, request does not hang
    b_fa=$(getcnt http_rdns_failed)
    t0=$(date +%s%N)
    chku "RD-6 PTR timeout -> 404 (geo verdict stands)"  rd1 66.249.66.15 "$UA_GBOT" 404 geo_whitelist
    ms=$(( ($(date +%s%N) - t0) / 1000000 ))
    [ "$ms" -ge 1500 ] && [ "$ms" -lt 5000 ] && ok "RD-6 answered after resolver_timeout (${ms} ms)" \
        || bad "RD-6 timing ${ms} ms (want ~2000, < 5000)"
    assert_delta "RD-6 http_rdns_failed (timeout)"       "$b_fa" "$(getcnt http_rdns_failed)" 1
    t0=$(date +%s%N)
    chku "RD-6' repeat -> error cached (60s), instant 404" rd1 66.249.66.15 "$UA_GBOT" 404 geo_whitelist
    ms=$(( ($(date +%s%N) - t0) / 1000000 ))
    [ "$ms" -lt 1000 ] && [ "$(qcount "$(rev4 66.249.66.15)")" -eq 1 ] \
        && ok "RD-6' no new query, ${ms} ms" || bad "RD-6' ${ms} ms, PTR queries $(qcount "$(rev4 66.249.66.15)")"

    # RD-7 flag off: rDNS configured but the bypass is off -> no DNS at all
    chku "RD-7 waf_geo_whitelist_verified_bot off -> 404" rd0 66.249.66.16 "$UA_GBOT" 404 geo_whitelist
    [ "$(qcount "$(rev4 66.249.66.16)")" -eq 0 ] && ok "RD-7 no DNS query with the flag off" \
        || bad "RD-7 DNS query issued with the flag off"

    # RD-c CIDR list present but IP outside it -> rDNS fallback lifts
    chku "RD-c CIDR miss -> FCrDNS fallback -> lifted"   rdc 66.249.66.17 "$UA_GBOT" 200 verified_bot
    # RD-a ai_crawler class with its own suffix
    chku "RD-a GPTBot + aibot.example FCrDNS -> lifted"  rda 66.249.66.18 "$UA_GPT" 200 verified_bot
    # RD-x second suffix; PTR answer upper-case with a trailing dot
    chku "RD-x google.com suffix, mixed-case PTR -> lifted" rd1 66.249.66.21 "$UA_GBOT" 200 verified_bot

    # RD-p three concurrent requests from one new address: all lifted, the
    # resolver coalesces / the cache absorbs -> a single PTR query
    # (wait on the probe pids only: a bare `wait` would also block on fake-dns)
    rdp_pids=""
    for i in 1 2 3; do rpu rd1 66.249.66.22 "$UA_GBOT" > "$HB_RENDER_DIR/rdp.$i" & rdp_pids="$rdp_pids $!"; done
    wait $rdp_pids
    okp=1; for i in 1 2 3; do [ "$(cat "$HB_RENDER_DIR/rdp.$i")" = "200 verified_bot" ] || okp=0; done
    [ "$okp" -eq 1 ] && ok "RD-p 3 concurrent requests all lifted" \
        || bad "RD-p concurrent results: $(cat "$HB_RENDER_DIR"/rdp.* | tr '\n' ' ')"
    [ "$(qcount "$(rev4 66.249.66.22)")" -eq 1 ] && ok "RD-p one PTR query for 3 concurrent requests" \
        || bad "RD-p PTR queries: $(qcount "$(rev4 66.249.66.22)")"
    rm -f "$HB_RENDER_DIR"/rdp.*

    # RD-r internal redirect (try_files -> /p-rd1, ctx zeroed): a cached
    # address is served from waf_rdns_cache; a new one suspends and resumes on
    # the r->internal hop. Every counter stays once-per-client-request: the
    # rdns operation counters are NOT bumped on an r->internal hop (same gate
    # as every other http_* counter), only the DNS traffic proves the work.
    b_ch=$(getcnt http_rdns_cache_hits); b_lk=$(getcnt http_rdns_lookups)
    b_ve=$(getcnt http_rdns_verified); b_rq=$(getcnt http_requests_total)
    chku "RD-r internal redirect, cached address -> lifted" rdr 66.249.66.10 "$UA_GBOT" 200 verified_bot
    assert_delta "RD-r cached: cache hit on the internal hop not counted" "$b_ch" "$(getcnt http_rdns_cache_hits)" 0
    chku "RD-r internal redirect, new address -> lookup on the hop -> lifted" rdr 66.249.66.23 "$UA_GBOT" 200 verified_bot
    assert_delta "RD-r new: lookup on the internal hop not counted" "$b_lk" "$(getcnt http_rdns_lookups)" 0
    assert_delta "RD-r new: verified on the internal hop not counted" "$b_ve" "$(getcnt http_rdns_verified)" 0
    [ "$(qcount "$(rev4 66.249.66.23)")" -eq 1 ] && ok "RD-r new: the hop really resolved (one PTR query)" \
        || bad "RD-r new: PTR queries $(qcount "$(rev4 66.249.66.23)") (want 1)"
    assert_delta "RD-r two client requests counted twice" "$b_rq" "$(getcnt http_requests_total)" 2

    # RD-9 client aborts mid-lookup (PTR pending, then forward pending): the
    # pool cleanup must cancel the resolver ctx; when the resolver timer would
    # have fired the request is long gone -> no crash, later requests still work
    for ip in 66.249.66.19 66.249.66.20; do
        exec 3<>/dev/tcp/127.0.0.1/28701
        printf 'GET /p-rd1 HTTP/1.1\r\nHost: repprec\r\nUser-Agent: %s\r\nX-Forwarded-For: %s\r\n\r\n' \
            "$UA_GBOT" "$ip" >&3
        sleep 0.3
        exec 3<&- 3>&-
    done
    sleep 2.5    # past resolver_timeout: a stale handler would fire now
    [ "$(qcount "$(rev4 66.249.66.19)")" -ge 1 ] && [ "$(qcount crawl-66-249-66-20.googlebot.com)" -ge 1 ] \
        && ok "RD-9 both aborted lookups really were in flight (PTR / forward)" \
        || bad "RD-9 aborted lookups never reached DNS (test did not exercise the cancel paths)"
    chku "RD-9 after aborts: normal request still served" rd1 66.249.66.10 "$UA_GBOT" 200 verified_bot

    # RD-d one overall deadline for PTR + forward: the PTR answer arrives
    # after 1.5s, the forward lookup is dropped. The forward step only gets
    # what is left of resolver_timeout (2s), so the request is answered at
    # ~2s -- not 1.5s + another full 2s.
    t0=$(date +%s%N)
    chku "RD-d PTR late + forward dropped -> 404"       rd1 66.249.66.26 "$UA_GBOT" 404 geo_whitelist
    ms=$(( ($(date +%s%N) - t0) / 1000000 ))
    [ "$ms" -ge 1500 ] && [ "$ms" -lt 2800 ] && ok "RD-d answered within one resolver_timeout (${ms} ms)" \
        || bad "RD-d timing ${ms} ms (want 1500..2800: one overall deadline)"
    [ "$(qcount crawl-66-249-66-26.googlebot.com)" -ge 1 ] && ok "RD-d forward lookup was issued" \
        || bad "RD-d forward lookup never issued"

    # RD-PA internal redirect while the PTR lookup is pending: the client
    # aborts -> 499 -> post_action -> ngx_http_internal_redirect zeroes r->ctx
    # and the request lives on in the hop (parked on the blackhole upstream,
    # 4s read timeout) past the original lookup's resolver_timeout (2s). The
    # stale resolver handler then fires on a request whose module ctx is NULL
    # (rdpa: hop has waf off) or a NEW ctx (rdpb: hop has waf on). It must not
    # dereference / overwrite that ctx nor re-run the phases, and the request
    # pool cleanup must not touch the already-freed resolver ctx again.
    pa_abort() { # LOCATION IP
        exec 3<>/dev/tcp/127.0.0.1/28701
        printf 'GET /p-%s HTTP/1.1\r\nHost: repprec\r\nUser-Agent: %s\r\nX-Forwarded-For: %s\r\n\r\n' \
            "$1" "$UA_GBOT" "$2" >&3
        sleep 0.3
        exec 3<&- 3>&-
    }
    b_up=$(grep -c 'upstream timed out' "$ELOG" 2>/dev/null)
    for v in "rdpa 66.249.66.24 ctx-NULL" "rdpb 66.249.66.25 ctx-new"; do
        set -- $v
        wa=$(wpid)
        pa_abort "$1" "$2"
        sleep 5      # past resolver_timeout (2s) and the hop's upstream timeout (4s)
        wb=$(wpid)
        [ "$(qcount "$(rev4 "$2")")" -ge 1 ] && ok "RD-PA $3: the PTR lookup really was pending" \
            || bad "RD-PA $3: no PTR query for $2 (test did not exercise the stale handler)"
        [ -n "$wa" ] && [ "$wa" = "$wb" ] && ok "RD-PA $3: worker survived the stale handler (pid $wa)" \
            || bad "RD-PA $3: worker pid changed ($wa -> $wb): crash/respawn"
    done
    a_up=$(grep -c 'upstream timed out' "$ELOG" 2>/dev/null)
    [ $((a_up - b_up)) -eq 2 ] && ok "RD-PA both post_action hops ran and ended on their own (upstream timeout)" \
        || bad "RD-PA post_action hops: $((a_up - b_up)) upstream timeouts logged (want 2)"
    if grep -Ei '\[alert\]|\[crit\]|header already sent|exited on signal' "$ELOG" >/dev/null 2>&1; then
        bad "RD-PA error.log has alert/crit/double-response lines"
    else
        ok "RD-PA no alert/crit/'header already sent' in error.log"
    fi
    # the pending-lookup slots were given back exactly once: a fresh address
    # still gets a real lookup (a leaked / underflowed counter would hit the cap)
    b_lk=$(getcnt http_rdns_lookups)
    chku "RD-PA follow-up: fresh address verifies" rd1 66.249.66.27 "$UA_GBOT" 200 verified_bot
    assert_delta "RD-PA follow-up: a real lookup ran"   "$b_lk" "$(getcnt http_rdns_lookups)" 1

    # RD-m v4-mapped client: normalized to IPv4 -> same cache entry as RD-1
    b_ch=$(getcnt http_rdns_cache_hits)
    chku "RD-m v4-mapped ::ffff:66.249.66.10 -> cache hit -> lifted" rd1 "::ffff:66.249.66.10" "$UA_GBOT" 200 verified_bot
    assert_delta "RD-m served by the IPv4 cache entry"  "$b_ch" "$(getcnt http_rdns_cache_hits)" 1

    # RD-e eviction: a flood of never-confirming addresses (rotating source
    # IPs, all NXDOMAIN) overfills the 32k cache; genuine CONFIRMED entries
    # must survive it (non-confirmed / expired entries are evicted first).
    b_ch=$(getcnt http_rdns_cache_hits); q10=$(qcount "$(rev4 66.249.66.10)")
    seq 0 799 | awk '{printf "10.77.%d.%d\n", int($1/250), $1%250+1}' \
        | xargs -P 8 -I{} curl -s -m 10 -o /dev/null -H "X-Forwarded-For: {}" -A "$UA_GBOT" \
              http://127.0.0.1:28701/p-rd1
    nfl=$(awk '$2 ~ /\.77\.10\.in-addr\.arpa$/' "$DNS_LOG" | wc -l)
    [ "$nfl" -ge 800 ] && ok "RD-e flood issued $nfl PTR lookups" || bad "RD-e flood issued only $nfl PTR lookups"
    sleep 1.5    # the resolver's own 1s cache must not answer for us
    chku "RD-e confirmed entry after the flood -> lifted" rd1 66.249.66.10 "$UA_GBOT" 200 verified_bot
    assert_delta "RD-e confirmed entry survived the flood (cache hit)" "$b_ch" "$(getcnt http_rdns_cache_hits)" 1
    [ "$(qcount "$(rev4 66.249.66.10)")" -eq "$q10" ] && ok "RD-e no re-resolution of the confirmed address" \
        || bad "RD-e confirmed address re-resolved ($q10 -> $(qcount "$(rev4 66.249.66.10)") PTR queries): evicted by the flood"

    w1=$(wpid)
    [ -n "$w0" ] && [ "$w0" = "$w1" ] && ok "RD worker survived the whole block (pid $w0)" \
        || bad "RD worker pid changed ($w0 -> $w1): crash/respawn"

    # counters exported in all three formats
    curl -s "$STAT/plain" | grep -q '^http_rdns_cache_hits [1-9]' \
        && ok "status plain: http_rdns_* counters" || bad "status plain missing http_rdns_cache_hits"
    curl -s "$STAT/json" | jq -e '.http.rdns_lookups >= 1 and .http.rdns_verified >= 1 and .http.rdns_failed >= 1 and .http.rdns_cache_hits >= 1' >/dev/null 2>&1 \
        && ok "status json: .http.rdns_{lookups,verified,failed,cache_hits}" || bad "status json missing rdns counters"
    curl -s "$STAT/prometheus" | grep -q '^heavybag_http_rdns_verified_total [1-9]' \
        && ok "status prometheus: heavybag_http_rdns_*_total" || bad "status prometheus missing heavybag_http_rdns_verified_total"
fi

echo
echo "================  error.log clean  ================"
if grep -Ei '\[crit\]|\[alert\]|\[emerg\]|segfault|exited on signal|worker process [0-9]+ exited|header already sent' "$ELOG" >/tmp/rp_errs 2>/dev/null; [ -s /tmp/rp_errs ]; then
    echo "  --- suspicious error.log lines:"; sed 's/^/      /' /tmp/rp_errs
    bad "error.log has crash/abort lines"
else
    ok "error.log clean (no crash/abort/worker-exit)"
fi
rm -f /tmp/rp_errs

echo
echo "================== RESULT: $pass passed, $fail failed =================="
[ "$fail" -eq 0 ]
