#!/usr/bin/env python3
"""
Offline (re)generator for a verified-crawler CIDR list -- the plain
"addr/prefix per line" file loaded by `waf_verified_bot <class> <path>` (used by
waf_fake_bot_block and waf_geo_whitelist_verified_bot).

The WAF never parses JSON and never does DNS at request time; this script is
the offline step (cron) that turns a crawler operator's published IP-range
JSON into that plain list. python3 stdlib only.

Data sources (published by the crawler operators; same JSON schema):
  Google (default):
    https://developers.google.com/static/crawling/ipranges/common-crawlers.json
    (the old .../search/apis/ipranges/googlebot.json URLs now 301-redirect to
    this file, so it is the only Google default)
  Bing (--bing):
    https://www.bing.com/toolbox/bingbot.json

  Schema: {"creationTime": "...",
           "prefixes": [{"ipv4Prefix": "a.b.c.d/n"} | {"ipv6Prefix": "x::/n"}, ...]}

Validation is fail-closed: every prefix must parse with `ipaddress` (strict --
no host bits set) and match its key's family, and may not be broader than
--max-v4-prefix (default /16) / --max-v6-prefix (default /32) -- a crawler
range is never 0.0.0.0/0, ::/0 or a /1, and such an entry would verify the
whole Internet. Fetches are pinned to the default source hosts
(developers.google.com, www.bing.com): a --url on another host, or a redirect
to another host or to non-HTTPS, is refused unless that host is named with
--allow-host. Any malformed document, entry or prefix, or any host / breadth
violation aborts the run WITHOUT touching --output. The merged set is deduplicated
and sorted (IPv4 first, then IPv6, by address then prefix length). A result
that is empty or smaller than --min (default 50) is refused, so a truncated or
hijacked download can never shrink the live list to near-nothing. The output is
written to a temp file in the destination directory, fsync'd and renamed over
--output atomically, so nginx never reads a half-written list.

Do NOT commit a generated real list into lists/: lists/verified-crawler.list is
the test fixture (documentation ranges). Write the real one next to your nginx
config and `nginx -s reload` after a successful run.

Usage:
    # Google only (network)
    regen-verified-crawler.py --output /etc/nginx/lists/verified-crawler.list
    # Google + Bing in one class list
    regen-verified-crawler.py --bing --output /etc/nginx/lists/verified-crawler.list
    # explicit URL(s) instead of the defaults (a non-default host must be
    # allowed explicitly)
    regen-verified-crawler.py --url https://example.net/ranges.json \\
        --allow-host example.net --output out.list
    # offline: pre-downloaded JSON file(s), no network at all
    regen-verified-crawler.py --input googlebot.json --input bingbot.json \\
        --output out.list --min 10

Exit status: 0 = list written; 1 = refused / error (output left untouched);
2 = usage error.
"""
import argparse
import datetime
import ipaddress
import json
import os
import sys
import tempfile
import urllib.parse
import urllib.request

GOOGLE_URL = "https://developers.google.com/static/crawling/ipranges/common-crawlers.json"
BING_URL = "https://www.bing.com/toolbox/bingbot.json"
DEFAULT_HOSTS = ("developers.google.com", "www.bing.com")

MAX_BYTES = 8 * 1024 * 1024          # a published range file is ~20 KB
USER_AGENT = "heavybag-regen-verified-crawler/1 (+python-urllib)"


class RegenError(Exception):
    """A refusal: the run aborts and --output is left untouched."""


def check_url(url, allowed_hosts):
    """Refuse anything but https:// on one of the allowed hosts."""
    try:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError as e:
        raise RegenError("unparsable URL %r: %s" % (url, e))
    if parts.scheme.lower() != "https":
        raise RegenError("refusing non-HTTPS source: %s" % url)
    if host not in allowed_hosts:
        raise RegenError("refusing host %r (%s): not in the allowed source hosts "
                         "%s; add it with --allow-host if it is really trusted"
                         % (host, url, ", ".join(sorted(allowed_hosts))))
    return url


class PinnedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to https:// on an allowed host."""

    def __init__(self, allowed_hosts):
        super().__init__()
        self.allowed_hosts = allowed_hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        newurl = urllib.parse.urljoin(req.full_url, newurl)
        try:
            check_url(newurl, self.allowed_hosts)
        except RegenError as e:
            raise RegenError("%s redirected (%d) to a refused target: %s"
                             % (req.full_url, code, e))
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url, timeout, allowed_hosts):
    """Download one JSON document over HTTPS (pinned redirects followed)."""
    check_url(url, allowed_hosts)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                               "Accept": "application/json"})
    opener = urllib.request.build_opener(PinnedRedirectHandler(allowed_hosts))
    try:
        with opener.open(req, timeout=timeout) as resp:
            check_url(resp.geturl(), allowed_hosts)
            data = resp.read(MAX_BYTES + 1)
    except RegenError:
        raise
    except Exception as e:   # URLError, HTTPError, timeout, ssl errors
        raise RegenError("fetch failed for %s: %s" % (url, e))
    if len(data) > MAX_BYTES:
        raise RegenError("%s: response larger than %d bytes" % (url, MAX_BYTES))
    return data


def read_input(path):
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_BYTES + 1)
    except OSError as e:
        raise RegenError("cannot read %s: %s" % (path, e))
    if len(data) > MAX_BYTES:
        raise RegenError("%s: larger than %d bytes" % (path, MAX_BYTES))
    return data


def parse(data, label, max_v4=16, max_v6=32):
    """
    Parse one range document. Returns (creationTime-or-None, [ip_network...]).
    Raises RegenError on any schema / prefix problem, including a prefix
    broader than /max_v4 (IPv4) or /max_v6 (IPv6) (fail-closed).
    """
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise RegenError("%s: not valid JSON: %s" % (label, e))
    if not isinstance(doc, dict) or not isinstance(doc.get("prefixes"), list):
        raise RegenError("%s: missing top-level \"prefixes\" array" % label)

    ctime = doc.get("creationTime")
    if ctime is not None and not isinstance(ctime, str):
        raise RegenError("%s: creationTime is not a string" % label)

    nets = []
    for i, ent in enumerate(doc["prefixes"]):
        if not isinstance(ent, dict):
            raise RegenError("%s: prefixes[%d] is not an object" % (label, i))
        v4 = ent.get("ipv4Prefix")
        v6 = ent.get("ipv6Prefix")
        if (v4 is None) == (v6 is None):
            raise RegenError("%s: prefixes[%d] needs exactly one of "
                             "ipv4Prefix / ipv6Prefix" % (label, i))
        raw, want = (v4, 4) if v4 is not None else (v6, 6)
        if not isinstance(raw, str):
            raise RegenError("%s: prefixes[%d] value is not a string" % (label, i))
        try:
            net = ipaddress.ip_network(raw.strip(), strict=True)
        except ValueError as e:
            raise RegenError("%s: prefixes[%d] invalid prefix %r: %s"
                             % (label, i, raw, e))
        if net.version != want:
            raise RegenError("%s: prefixes[%d] %s is not IPv%d"
                             % (label, i, raw, want))
        limit, opt = (max_v4, "--max-v4-prefix") if want == 4 else (max_v6, "--max-v6-prefix")
        if net.prefixlen < limit:
            raise RegenError("%s: prefixes[%d] %s is broader than /%d (%s); "
                             "refusing" % (label, i, net, limit, opt))
        nets.append(net)
    return ctime, nets


def sort_key(net):
    return (net.version, int(net.network_address), net.prefixlen)


def render(nets, sources, generated_at):
    out = [
        "# ngx_http_heavybag_module - verified-crawler CIDR list (GENERATED -- do not hand-edit)",
        "#",
        "# Built by tools/regen-verified-crawler.py; load with",
        "#     waf_verified_bot crawler <this file>;",
        "# Re-run the generator and `nginx -s reload` to refresh.",
        "#",
        "# generated-at: %s" % generated_at,
    ]
    for src, ctime, count in sources:
        out.append("# source: %s (creationTime %s, %d prefixes)"
                   % (src, ctime if ctime else "n/a", count))
    v4 = sum(1 for n in nets if n.version == 4)
    out.append("# total: %d unique (%d IPv4, %d IPv6)" % (len(nets), v4, len(nets) - v4))
    out.append("")
    out.extend(str(n) for n in nets)
    return "\n".join(out) + "\n"


def write_atomic(path, text):
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".regen-verified-crawler.", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def build_args(argv):
    p = argparse.ArgumentParser(
        description="Convert published crawler IP-range JSON into a heavybag "
                    "waf_verified_bot CIDR list.")
    p.add_argument("--output", "-o", required=True,
                   help="destination list (replaced atomically)")
    p.add_argument("--input", "-i", action="append", default=[], metavar="FILE",
                   help="read a pre-downloaded JSON file instead of fetching "
                        "(repeatable; disables all network access)")
    p.add_argument("--url", action="append", default=[], metavar="URL",
                   help="fetch this HTTPS JSON URL instead of the Google "
                        "default (repeatable)")
    p.add_argument("--bing", action="store_true",
                   help="also fetch Bing's bingbot.json")
    p.add_argument("--min", type=int, default=50, metavar="N",
                   help="refuse to write fewer than N unique prefixes (default 50)")
    p.add_argument("--timeout", type=float, default=30.0, metavar="SEC",
                   help="per-URL fetch timeout (default 30)")
    p.add_argument("--max-v4-prefix", type=int, default=16, metavar="N",
                   help="refuse IPv4 prefixes broader than /N (default 16)")
    p.add_argument("--max-v6-prefix", type=int, default=32, metavar="N",
                   help="refuse IPv6 prefixes broader than /N (default 32)")
    p.add_argument("--allow-host", action="append", default=[], metavar="HOST",
                   help="also allow fetching from / being redirected to HOST "
                        "(repeatable; default: %s only)" % ", ".join(DEFAULT_HOSTS))
    a = p.parse_args(argv)
    if a.input and (a.url or a.bing or a.allow_host):
        p.error("--input is offline-only; it cannot be combined with "
                "--url / --bing / --allow-host")
    if a.min < 1:
        p.error("--min must be >= 1")
    if not 0 <= a.max_v4_prefix <= 32:
        p.error("--max-v4-prefix must be 0..32")
    if not 0 <= a.max_v6_prefix <= 128:
        p.error("--max-v6-prefix must be 0..128")
    return a


def main(argv=None):
    a = build_args(sys.argv[1:] if argv is None else argv)

    allowed = frozenset(DEFAULT_HOSTS) | frozenset(h.lower().rstrip(".") for h in a.allow_host)

    if a.input:
        jobs = [(path, lambda path=path: read_input(path)) for path in a.input]
    else:
        urls = list(a.url) if a.url else [GOOGLE_URL]
        if a.bing:
            urls.append(BING_URL)
        jobs = [(u, lambda u=u: fetch(u, a.timeout, allowed)) for u in urls]

    try:
        # refuse a disallowed --url before any network traffic at all
        if not a.input:
            for u in urls:
                check_url(u, allowed)
        seen = set()
        sources = []
        for label, load in jobs:
            ctime, nets = parse(load(), label, a.max_v4_prefix, a.max_v6_prefix)
            sources.append((label, ctime, len(nets)))
            seen.update(nets)

        nets = sorted(seen, key=sort_key)
        if not nets:
            raise RegenError("no prefixes in any source; refusing to write")
        if len(nets) < a.min:
            raise RegenError("only %d unique prefixes (< --min %d); refusing to "
                             "write" % (len(nets), a.min))

        now = datetime.datetime.now(datetime.timezone.utc)
        text = render(nets, sources, now.strftime("%Y-%m-%dT%H:%M:%SZ"))
        write_atomic(a.output, text)
    except RegenError as e:
        sys.stderr.write("regen-verified-crawler: %s\n" % e)
        return 1
    except OSError as e:
        sys.stderr.write("regen-verified-crawler: write failed: %s\n" % e)
        return 1

    v4 = sum(1 for n in nets if n.version == 4)
    sys.stderr.write("regen-verified-crawler: wrote %d prefixes (%d IPv4, %d IPv6) "
                     "to %s\n" % (len(nets), v4, len(nets) - v4, a.output))
    return 0


if __name__ == "__main__":
    sys.exit(main())
