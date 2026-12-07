#!/usr/bin/env python3
"""
Offline (re)generator for a verified-crawler CIDR list -- the plain
"addr/prefix per line" file loaded by `waf_verified_bot <class> <path>` (used by
waf_fake_bot_block and waf_geo_whitelist_verified_bot).

The WAF never parses JSON and never does DNS at request time; this script is
the offline step (cron) that turns a crawler operator's published IP-range
JSON into that plain list. python3 stdlib only.

Data sources (published by the crawler operators; same JSON schema), selected
by name with --source (repeatable; `--list-sources` prints the table):

  crawler class  (group `crawler`    -> waf_verified_bot crawler <file>)
    google               developers.google.com .../ipranges/common-crawlers.json
                         (DEFAULT when no --source / --url is given; the old
                         .../search/apis/ipranges/googlebot.json 301s here)
    google-special       developers.google.com .../ipranges/special-crawlers.json
                         (AdsBot-Google, Mediapartners-Google, ...)
    bing                 www.bing.com/toolbox/bingbot.json   (also: --bing)
    applebot             search.developer.apple.com/applebot.json
    duckduckbot          duckduckgo.com/duckduckbot.json
    seznam               search.seznam.cz/ipranges/seznambot.json
  ai_crawler class (group `ai_crawler` -> waf_verified_bot ai_crawler <file>)
    openai-gptbot, openai-searchbot, openai-chatgpt-user, openai-adsbot,
    anthropic, perplexity-bot, perplexity-user, duckassistbot, commoncrawl,
    mistral-user, mistral-index,
    google-agent         developers.google.com .../ipranges/user-triggered-agents.json
                         (Google-Agent, user-triggered; Google-owned ranges)
    claude-agent         claude.com/.well-known/sail  (Claude-Agent; SAIL file,
                         see below)

  Schema: {"creationTime": "...",
           "prefixes": [{"ipv4Prefix": "a.b.c.d/n"} | {"ipv6Prefix": "x::/n"}, ...]}

  except claude-agent: an Anthropic SAIL file (schema
  "draft-kelley-webbotauth-sail-*", a TOML subset) read by an own fail-closed
  parser -- top-level `key = value` (basic "string", integer, bool, RFC 3339
  datetime), [[prefix_sets]] / [[services]] tables, arrays of basic strings,
  `#` comments; anything else is refused. The ipv4_prefixes / ipv6_prefixes of
  ALL [[prefix_sets]] are taken (bare IPs become /32 / /128); `modified` is
  reported as the creationTime.

Keep the two classes in separate files (one run per group): a list loaded as
`crawler` verifies a search-engine UA, one loaded as `ai_crawler` an AI-crawler
UA; the generated header names the class the selected presets belong to.

Validation is fail-closed: every prefix must parse with `ipaddress` (strict --
no host bits set) and match its key's family, and may not be broader than
--max-v4-prefix (default /16) / --max-v6-prefix (default /32) -- a crawler
range is never 0.0.0.0/0, ::/0 or a /1, and such an entry would verify the
whole Internet. Every fetch is pinned per source: a preset may only be fetched
from -- and redirected to -- its own host (selecting preset X never allows
preset Y's host); a --url is pinned to the legacy default hosts
(developers.google.com, www.bing.com). Any other host, and any redirect to
another host or to non-HTTPS, is refused unless that host is named with
--allow-host (which extends every source's pin). Any malformed document, entry or prefix, or any host / breadth
violation aborts the run WITHOUT touching --output. The merged set is deduplicated
and sorted (IPv4 first, then IPv6, by address then prefix length). A result
that is empty or smaller than --min (default 50) is refused, so a truncated or
hijacked download can never shrink the live list to near-nothing. The output is
written to a temp file in the destination directory, fsync'd and renamed over
--output atomically, so nginx never reads a half-written list.

Unchanged output is not rewritten: after all the checks above pass, if
--output already exists and its non-comment, non-blank lines (stripped) are
exactly the new sorted prefix list, the file is left as is (same bytes, same
mtime) and the run exits 0 with "unchanged (N prefixes)" on stderr. Header-only
differences -- generated-at, a source's creationTime, the source list -- count
as unchanged. An existing file that cannot be read (missing, unreadable,
non-ASCII) is simply rewritten. So a cron wrapper can `nginx -s reload` only
when the file changed (md5 or mtime).

Do NOT commit a generated real list into lists/: lists/verified-crawler.list is
the test fixture (documentation ranges). Write the real one next to your nginx
config and `nginx -s reload` after a successful run.

Usage:
    # what can be selected
    regen-verified-crawler.py --list-sources
    # Google only (network)
    regen-verified-crawler.py --output /etc/nginx/lists/verified-crawler.list
    # Google + Bing in one class list (--bing == --source bing, plus the
    # Google default)
    regen-verified-crawler.py --bing --output /etc/nginx/lists/verified-crawler.list
    # every search-engine crawler / every AI crawler, one file per class
    regen-verified-crawler.py --source crawler \\
        --output /etc/nginx/lists/verified-crawler.list
    regen-verified-crawler.py --source ai_crawler \\
        --output /etc/nginx/lists/verified-ai-crawler.list
    # explicit URL(s) instead of the defaults (a non-default host must be
    # allowed explicitly); --url and --source may be combined
    regen-verified-crawler.py --url https://example.net/ranges.json \\
        --allow-host example.net --output out.list
    # offline: pre-downloaded JSON file(s), no network at all (cannot be
    # combined with --source / --url / --bing / --allow-host)
    regen-verified-crawler.py --input googlebot.json --input bingbot.json \\
        --output out.list --min 10

Exit status: 0 = list written, or prefix set unchanged and --output left as
is (or --list-sources printed); 1 = refused / error (output left untouched);
2 = usage error (incl. an unknown --source name).
"""
import argparse
import datetime
import ipaddress
import json
import os
import re
import sys
import tempfile
import collections
import urllib.parse
import urllib.request


class Preset(collections.namedtuple("Preset", "name cls url fmt",
                                    defaults=("json",))):
    """One named source: its waf_verified_bot class, its HTTPS URL and its
    document format (a FORMATS key). The fetch is pinned to the URL's own host
    (`host`)."""
    __slots__ = ()

    @property
    def host(self):
        return urllib.parse.urlsplit(self.url).hostname


# Reviewed sources only (each publishes the {"prefixes": [...]} schema above --
# claude-agent: a SAIL file -- at a stable URL on the operator's own domain,
# and the bot's UA is verifiable against it).
#   - google-agent: Google's crawler docs (crawlers-fetchers/
#     google-user-triggered-fetchers, "Google-Agent" entry) say Google-Agent --
#     agents hosted on Google infrastructure acting on a user request -- "uses
#     IP ranges from user-triggered-agents.json" -- a file of its own, separate
#     from the App Engine tenant-zone fetchers set below. Its IPv6 ranges are
#     Google-owned 2001:4860::/32 space; same schema and host
#     (developers.google.com) as the other Google presets.
#   - claude-agent: the one non-JSON source. Anthropic publishes the Claude-
#     Agent egress addresses as a SAIL file (draft-kelley-webbotauth-sail) at
#     claude.com/.well-known/sail -- same host as the `anthropic` preset,
#     separate file. Every [[prefix_sets]] in it is taken, not only the sets
#     the Claude-Agent [[services]] entry names (operator decision).
# Deliberately NOT presets:
#   - Google user-triggered-fetchers.json: the ranges' rDNS is
#     *.gae.googleusercontent.com, i.e. Google App Engine -- any App Engine
#     tenant can deploy there and fetch with any UA, so "in range" does not
#     mean "is Google".
#   - Google user-triggered-fetchers-google.json: the docs do not say which
#     products it covers; if it includes Apps Script / App Engine (user-
#     supplied code), a preset would let any such script pass the ai_crawler
#     fake-bot check. Pending an operator decision.
#   - Amazon (Amazonbot): ranges are embedded in an HTML page as bare IPs, no
#     machine-readable prefix file.
#   - Meta (meta-externalagent / FacebookBot / HatchFeed), Bytespider, xAI: publish no
#     range file at all.
PRESETS = collections.OrderedDict((p.name, p) for p in (
    # -- crawler class (search engines) --
    Preset("google", "crawler",
           "https://developers.google.com/static/crawling/ipranges/common-crawlers.json"),
    Preset("google-special", "crawler",
           "https://developers.google.com/static/crawling/ipranges/special-crawlers.json"),
    Preset("bing", "crawler", "https://www.bing.com/toolbox/bingbot.json"),
    Preset("applebot", "crawler", "https://search.developer.apple.com/applebot.json"),
    Preset("duckduckbot", "crawler", "https://duckduckgo.com/duckduckbot.json"),
    Preset("seznam", "crawler", "https://search.seznam.cz/ipranges/seznambot.json"),
    # -- ai_crawler class (LLM / AI agents) --
    Preset("openai-gptbot", "ai_crawler", "https://openai.com/gptbot.json"),
    Preset("openai-searchbot", "ai_crawler", "https://openai.com/searchbot.json"),
    Preset("openai-chatgpt-user", "ai_crawler", "https://openai.com/chatgpt-user.json"),
    Preset("openai-adsbot", "ai_crawler", "https://openai.com/adsbot.json"),
    Preset("anthropic", "ai_crawler", "https://claude.com/crawling/bots.json"),
    Preset("perplexity-bot", "ai_crawler", "https://www.perplexity.ai/perplexitybot.json"),
    Preset("perplexity-user", "ai_crawler", "https://www.perplexity.ai/perplexity-user.json"),
    Preset("duckassistbot", "ai_crawler", "https://duckduckgo.com/duckassistbot.json"),
    Preset("commoncrawl", "ai_crawler", "https://index.commoncrawl.org/ccbot.json"),
    Preset("mistral-user", "ai_crawler", "https://mistral.ai/mistralai-user-ips.json"),
    Preset("mistral-index", "ai_crawler", "https://mistral.ai/mistralai-index-ips.json"),
    Preset("google-agent", "ai_crawler",
           "https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json"),
    Preset("claude-agent", "ai_crawler", "https://claude.com/.well-known/sail", "sail"),
))

# --source group name -> preset names (a group is exactly one class)
GROUPS = collections.OrderedDict(
    (cls, tuple(n for n, p in PRESETS.items() if p.cls == cls))
    for cls in ("crawler", "ai_crawler"))

DEFAULT_SOURCE = "google"
GOOGLE_URL = PRESETS["google"].url
BING_URL = PRESETS["bing"].url
# legacy pin for --url (the two original default hosts)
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


def check_prefix(raw, want, where, label, max_v4, max_v6):
    """One published prefix -> ip_network, or RegenError: must be a string,
    parse strictly (no host bits; a bare address becomes /32 or /128), be
    IPv`want` and not broader than /max_v4 / /max_v6."""
    if not isinstance(raw, str):
        raise RegenError("%s: %s value is not a string" % (label, where))
    try:
        net = ipaddress.ip_network(raw.strip(), strict=True)
    except ValueError as e:
        raise RegenError("%s: %s invalid prefix %r: %s" % (label, where, raw, e))
    if net.version != want:
        raise RegenError("%s: %s %s is not IPv%d" % (label, where, raw, want))
    limit, opt = (max_v4, "--max-v4-prefix") if want == 4 else (max_v6, "--max-v6-prefix")
    if net.prefixlen < limit:
        raise RegenError("%s: %s %s is broader than /%d (%s); "
                         "refusing" % (label, where, net, limit, opt))
    return net


def parse_json(data, label, max_v4=16, max_v6=32):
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
        nets.append(check_prefix(raw, want, "prefixes[%d]" % i, label,
                                 max_v4, max_v6))
    return ctime, nets


# --- SAIL (claude-agent): own minimal TOML-subset parser, fail-closed -------
SAIL_SCHEMA_PREFIX = "draft-kelley-webbotauth-sail-"
SAIL_TABLE_ARRAYS = ("prefix_sets", "services")
_SAIL_KEY = re.compile(r"[A-Za-z0-9_-]+\Z")
_SAIL_HEADER = re.compile(r"\[\[\s*([A-Za-z0-9_-]+)\s*\]\]\Z")
_SAIL_STRING = re.compile(r'"([^"]*)"\Z')
_SAIL_INT = re.compile(r"[+-]?(?:0|[1-9][0-9]*)\Z")
_SAIL_DATETIME = re.compile(r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?"
                            r"(?:[Zz]|[+-]\d{2}:\d{2})\Z")


def _sail_code(line, label, lineno):
    """`line` without its `#` comment (a `#` inside a "string" is kept).
    Refuses literal 'strings', backslash escapes and a string left open at the
    end of the line (basic strings never span lines)."""
    in_str = False
    for i, c in enumerate(line):
        if in_str:
            if c == '"':
                in_str = False
            elif c == "\\":
                raise RegenError("%s: line %d: escape sequences in strings are "
                                 "not supported" % (label, lineno))
        elif c == '"':
            in_str = True
        elif c == "'":
            raise RegenError("%s: line %d: literal (single-quoted) strings are "
                             "not supported" % (label, lineno))
        elif c == "#":
            return line[:i]
    if in_str:
        raise RegenError("%s: line %d: unterminated string" % (label, lineno))
    return line


def _sail_array(text, label, lineno):
    """Parse an array of basic strings; `text` is everything after the `[`
    (comments already removed, lines joined by \\n). Returns (items, text
    after the `]`), or None when the `]` has not been reached yet."""
    items, pos, n = [], 0, len(text)
    while True:
        while pos < n and text[pos] in " \t\r\n":
            pos += 1
        if pos == n:
            return None
        if text[pos] == "]":
            return items, text[pos + 1:]
        if text[pos] != '"':
            raise RegenError("%s: line %d: array elements must be basic "
                             "\"strings\"" % (label, lineno))
        end = text.index('"', pos + 1)     # _sail_code: strings are closed
        items.append(text[pos + 1:end])
        pos = end + 1
        while pos < n and text[pos] in " \t\r\n":
            pos += 1
        if pos == n:
            return None
        if text[pos] == ",":
            pos += 1
        elif text[pos] != "]":
            raise RegenError("%s: line %d: expected ',' or ']' in array"
                             % (label, lineno))


def _sail_scalar(value, label, lineno):
    m = _SAIL_STRING.match(value)
    if m:
        return m.group(1)
    if value in ("true", "false"):
        return value == "true"
    if _SAIL_INT.match(value):
        return int(value)
    if _SAIL_DATETIME.match(value):
        return value                       # kept as the string it is
    if value.startswith("{"):
        raise RegenError("%s: line %d: inline tables are not supported"
                         % (label, lineno))
    raise RegenError("%s: line %d: unsupported value %r" % (label, lineno, value))


def parse_sail_toml(text, label):
    """
    The TOML subset a SAIL file uses -> dict: top-level `key = value` (basic
    "string", integer, bool, RFC 3339 datetime kept as a string), arrays of
    basic strings (multi-line, trailing comma, empty), [[prefix_sets]] /
    [[services]] arrays of tables (-> lists of dicts), `#` comments. Anything
    else -- other table headers, inline tables, literal strings, escapes,
    dotted / quoted keys, floats, unterminated arrays, duplicate keys -- is a
    RegenError.
    """
    top = {}
    cur = top
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        lineno = i + 1
        code = _sail_code(lines[i], label, lineno).strip()
        i += 1
        if not code:
            continue
        if code.startswith("["):
            m = _SAIL_HEADER.match(code)
            if not m or m.group(1) not in SAIL_TABLE_ARRAYS:
                raise RegenError("%s: line %d: unsupported table header %r (only "
                                 "[[prefix_sets]] / [[services]])"
                                 % (label, lineno, code))
            arr = top.setdefault(m.group(1), [])
            if not isinstance(arr, list) or any(not isinstance(t, dict) for t in arr):
                raise RegenError("%s: line %d: duplicate key %r"
                                 % (label, lineno, m.group(1)))
            cur = {}
            arr.append(cur)
            continue
        key, eq, value = code.partition("=")
        key, value = key.strip(), value.strip()
        if not eq or not _SAIL_KEY.match(key):
            raise RegenError("%s: line %d: expected `key = value` with a bare key, "
                             "got %r" % (label, lineno, code))
        if key in cur:
            raise RegenError("%s: line %d: duplicate key %r" % (label, lineno, key))
        if value.startswith("["):
            buf, got = value[1:], None
            while True:
                got = _sail_array(buf, label, lineno)
                if got is not None:
                    break
                if i >= len(lines):
                    raise RegenError("%s: line %d: unterminated array %r"
                                     % (label, lineno, key))
                buf += "\n" + _sail_code(lines[i], label, i + 1)
                i += 1
            items, rest = got
            if rest.strip():
                raise RegenError("%s: line %d: unexpected text after array %r"
                                 % (label, lineno, key))
            cur[key] = items
        else:
            cur[key] = _sail_scalar(value, label, lineno)
    return top


def parse_sail(data, label, max_v4=16, max_v6=32):
    """
    Parse one SAIL file (schema draft-kelley-webbotauth-sail-*). Returns
    (modified-or-None, [ip_network...]) with the ipv4_prefixes / ipv6_prefixes
    of ALL [[prefix_sets]]; the same per-prefix checks as the JSON parser.
    """
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise RegenError("%s: not valid UTF-8: %s" % (label, e))
    doc = parse_sail_toml(text, label)
    schema = doc.get("schema")
    if not isinstance(schema, str) or not schema.startswith(SAIL_SCHEMA_PREFIX):
        raise RegenError("%s: schema %r is not %s* (not a SAIL file)"
                         % (label, schema, SAIL_SCHEMA_PREFIX))
    modified = doc.get("modified")
    sets = doc.get("prefix_sets", [])
    if not isinstance(sets, list) or any(not isinstance(s, dict) for s in sets):
        raise RegenError("%s: prefix_sets must be [[prefix_sets]] tables" % label)

    nets = []
    for s, pset in enumerate(sets):
        for key, want in (("ipv4_prefixes", 4), ("ipv6_prefixes", 6)):
            raws = pset.get(key, [])
            if not isinstance(raws, list):
                raise RegenError("%s: prefix_sets[%d].%s is not an array"
                                 % (label, s, key))
            for j, raw in enumerate(raws):
                nets.append(check_prefix(raw, want, "prefix_sets[%d].%s[%d]"
                                         % (s, key, j), label, max_v4, max_v6))
    return (modified if isinstance(modified, str) else None), nets


FORMATS = {"json": parse_json, "sail": parse_sail}


def parse(data, label, max_v4=16, max_v6=32, fmt="json"):
    """Parse one downloaded document with its format's parser (FORMATS)."""
    return FORMATS[fmt](data, label, max_v4, max_v6)


def sort_key(net):
    return (net.version, int(net.network_address), net.prefixlen)


def render(nets, sources, generated_at, cls="crawler"):
    out = [
        "# ngx_http_heavybag_module - verified-crawler CIDR list (GENERATED -- do not hand-edit)",
        "#",
        "# Built by tools/regen-verified-crawler.py; load with",
        "#     waf_verified_bot %s <this file>;" % cls,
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


def existing_prefixes(path):
    """The stripped non-comment, non-blank lines of an existing --output, or
    None if it cannot be read (missing, unreadable, non-ASCII) -- the caller
    then simply writes as usual."""
    try:
        with open(path, encoding="ascii") as f:
            return [s for s in (l.strip() for l in f) if s and not s.startswith("#")]
    except (OSError, UnicodeDecodeError):
        return None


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
    names = list(PRESETS) + list(GROUPS)
    p.add_argument("--output", "-o",
                   help="destination list (replaced atomically; required "
                        "unless --list-sources)")
    p.add_argument("--input", "-i", action="append", default=[], metavar="FILE",
                   help="read a pre-downloaded JSON file instead of fetching "
                        "(repeatable; disables all network access)")
    p.add_argument("--source", "-s", action="append", default=[], metavar="NAME",
                   choices=names,
                   help="fetch a named preset or group instead of the Google "
                        "default (repeatable; one of: %s)" % ", ".join(names))
    p.add_argument("--list-sources", action="store_true",
                   help="print the preset table (name, class, URL) and exit")
    p.add_argument("--url", action="append", default=[], metavar="URL",
                   help="fetch this HTTPS JSON URL instead of the Google "
                        "default (repeatable; may be combined with --source)")
    p.add_argument("--bing", action="store_true",
                   help="also fetch Bing's bingbot.json (alias for adding "
                        "--source bing)")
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
                        "(repeatable; extends every source's pin -- a preset "
                        "is pinned to its own host, a --url to %s)"
                        % ", ".join(DEFAULT_HOSTS))
    a = p.parse_args(argv)
    if a.list_sources:
        return a
    if not a.output:
        p.error("the following arguments are required: --output/-o")
    if a.input and (a.url or a.bing or a.source or a.allow_host):
        p.error("--input is offline-only; it cannot be combined with "
                "--url / --source / --bing / --allow-host")
    if a.min < 1:
        p.error("--min must be >= 1")
    if not 0 <= a.max_v4_prefix <= 32:
        p.error("--max-v4-prefix must be 0..32")
    if not 0 <= a.max_v6_prefix <= 128:
        p.error("--max-v6-prefix must be 0..128")
    return a


def list_sources(out):
    w = max(len(n) for n in PRESETS)
    for n, p in PRESETS.items():
        out.write("%-*s  %-10s  %s\n" % (w, n, p.cls, p.url))
    for g, members in GROUPS.items():
        out.write("%-*s  %-10s  group: %s\n" % (w, g, "(group)", " ".join(members)))


def select_presets(a):
    """--source names (groups expanded) + --bing, de-duplicated in first-seen
    order. No --source / --url / --bing at all -> the Google default."""
    names = []
    for s in a.source:
        names.extend(GROUPS.get(s, (s,)))
    if a.bing:
        if not a.source and not a.url:
            names.append(DEFAULT_SOURCE)     # legacy: --bing == Google + Bing
        names.append("bing")
    if not names and not a.url:
        names.append(DEFAULT_SOURCE)
    seen = set()
    return [PRESETS[n] for n in names if not (n in seen or seen.add(n))]


def main(argv=None):
    a = build_args(sys.argv[1:] if argv is None else argv)

    if a.list_sources:
        list_sources(sys.stdout)
        return 0

    extra = frozenset(h.lower().rstrip(".") for h in a.allow_host)
    cls = "crawler"

    if a.input:
        jobs = [(path, None, "json", lambda path=path: read_input(path))
                for path in a.input]
    else:
        # per-source pin: a preset only ever talks to its own host, a --url
        # to the legacy default hosts; --allow-host extends every pin
        targets = [(u, frozenset(DEFAULT_HOSTS) | extra, "json") for u in a.url]
        presets = select_presets(a)
        targets += [(p.url, frozenset({p.host}) | extra, p.fmt) for p in presets]
        classes = {p.cls for p in presets} | ({"crawler"} if a.url else set())
        if len(classes) > 1:
            sys.stderr.write("regen-verified-crawler: warning: mixing crawler "
                             "and ai_crawler sources in one list; generate one "
                             "file per class\n")
        elif classes:
            cls = classes.pop()
        jobs = [(u, pin, fmt, lambda u=u, pin=pin: fetch(u, a.timeout, pin))
                for u, pin, fmt in targets]

    try:
        # refuse a disallowed source before any network traffic at all
        for u, pin, _, _ in jobs:
            if pin is not None:
                check_url(u, pin)
        seen = set()
        sources = []
        for label, _, fmt, load in jobs:
            ctime, nets = parse(load(), label, a.max_v4_prefix, a.max_v6_prefix, fmt)
            sources.append((label, ctime, len(nets)))
            seen.update(nets)

        nets = sorted(seen, key=sort_key)
        if not nets:
            raise RegenError("no prefixes in any source; refusing to write")
        if len(nets) < a.min:
            raise RegenError("only %d unique prefixes (< --min %d); refusing to "
                             "write" % (len(nets), a.min))

        # all fail-closed checks are above: only a valid, big-enough result
        # gets this far. An identical prefix list (header-only differences
        # such as generated-at / creationTime / source list ignored) leaves
        # the file untouched, so a wrapper can reload only on a real change.
        if existing_prefixes(a.output) == [str(n) for n in nets]:
            sys.stderr.write("regen-verified-crawler: unchanged (%d prefixes), "
                             "%s left as is\n" % (len(nets), a.output))
            return 0

        now = datetime.datetime.now(datetime.timezone.utc)
        text = render(nets, sources, now.strftime("%Y-%m-%dT%H:%M:%SZ"), cls)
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
