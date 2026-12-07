#!/usr/bin/env python3
"""
Offline unit test for tools/regen-verified-crawler.py (python3 stdlib only).

Drives the generator as a subprocess with --input fixture JSON written to a
temp dir, and drives --source / --url selection in-process with fetch()
replaced by a recorder -- never touches the network. Run from run-unit-tests.sh (heavybag_unit)
or by hand:  python3 -I tests/unit/test-regen-verified-crawler.py -v
"""
import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.normpath(os.path.join(HERE, "..", "..", "tools",
                                     "regen-verified-crawler.py"))


def doc(prefixes, ctime="2026-12-01T00:00:00.000000"):
    d = {"prefixes": prefixes}
    if ctime is not None:
        d["creationTime"] = ctime
    return d


class ToolCase(unittest.TestCase):
    """Temp-dir fixture + subprocess driver shared by the tool test classes."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.out = os.path.join(self.dir, "out.list")

    def tearDown(self):
        self.tmp.cleanup()

    def put(self, name, obj):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as f:
            if isinstance(obj, str):
                f.write(obj)
            else:
                json.dump(obj, f)
        return path

    def run_tool(self, *args):
        return subprocess.run([sys.executable, "-I", TOOL] + list(args),
                              capture_output=True, text=True, timeout=60)

    def cidrs(self):
        with open(self.out, encoding="ascii") as f:
            return [l.strip() for l in f if l.strip() and not l.startswith("#")]


class RegenVerifiedCrawlerTest(ToolCase):

    # --- happy path -------------------------------------------------------
    def test_merge_dedupe_sort_v4_then_v6(self):
        g = self.put("g.json", doc([
            {"ipv6Prefix": "2001:4860:4801:10::/64"},
            {"ipv4Prefix": "66.249.79.0/27"},
            {"ipv4Prefix": "66.249.64.0/27"},
            {"ipv4Prefix": "66.249.64.0/27"},          # duplicate
        ]))
        b = self.put("b.json", doc([
            {"ipv4Prefix": "40.77.167.0/24"},
            {"ipv6Prefix": "2001:4860:4801:2::/64"},
            {"ipv4Prefix": "66.249.79.0/27"},          # cross-file duplicate
        ], ctime="2024-01-03T10:00:00.121331"))
        r = self.run_tool("--input", g, "--input", b, "--output", self.out,
                          "--min", "1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.cidrs(), [
            "40.77.167.0/24",
            "66.249.64.0/27",
            "66.249.79.0/27",
            "2001:4860:4801:2::/64",
            "2001:4860:4801:10::/64",
        ])
        with open(self.out, encoding="ascii") as f:
            head = f.read()
        self.assertIn("# source: %s (creationTime 2026-12-01T00:00:00.000000, 4 prefixes)" % g, head)
        self.assertIn("creationTime 2024-01-03T10:00:00.121331", head)
        self.assertIn("# generated-at: ", head)
        self.assertIn("# total: 5 unique (3 IPv4, 2 IPv6)", head)
        self.assertEqual(os.stat(self.out).st_mode & 0o777, 0o644)

    def test_missing_creation_time_is_tolerated(self):
        p = self.put("g.json", doc([{"ipv4Prefix": "192.0.2.0/24"}], ctime=None))
        r = self.run_tool("--input", p, "--output", self.out, "--min", "1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.cidrs(), ["192.0.2.0/24"])

    def test_min_sanity_count_default_50(self):
        many = [{"ipv4Prefix": "10.%d.0.0/16" % i} for i in range(50)]
        p = self.put("g.json", doc(many))
        r = self.run_tool("--input", p, "--output", self.out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(self.cidrs()), 50)

    # --- refusals: output must stay untouched -----------------------------
    def assert_refused(self, r, needle):
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn(needle, r.stderr)
        with open(self.out, encoding="ascii") as f:
            self.assertEqual(f.read(), "SENTINEL\n")
        # no stray temp file left next to the output
        self.assertEqual(sorted(n for n in os.listdir(self.dir)
                                if n.startswith(".regen-verified-crawler.")), [])

    def sentinel(self):
        with open(self.out, "w", encoding="ascii") as f:
            f.write("SENTINEL\n")

    def test_below_min_refused(self):
        self.sentinel()
        p = self.put("g.json", doc([{"ipv4Prefix": "192.0.2.0/24"}]))
        self.assert_refused(self.run_tool("--input", p, "--output", self.out),
                            "< --min 50")

    def test_empty_refused(self):
        self.sentinel()
        p = self.put("g.json", doc([]))
        self.assert_refused(self.run_tool("--input", p, "--output", self.out,
                                          "--min", "1"), "no prefixes")

    def test_invalid_prefix_refused(self):
        self.sentinel()
        p = self.put("g.json", doc([{"ipv4Prefix": "192.0.2.0/24"},
                                    {"ipv4Prefix": "300.1.2.0/24"}]))
        self.assert_refused(self.run_tool("--input", p, "--output", self.out,
                                          "--min", "1"), "invalid prefix")

    def test_host_bits_refused(self):
        self.sentinel()
        p = self.put("g.json", doc([{"ipv4Prefix": "192.0.2.1/24"}]))
        self.assert_refused(self.run_tool("--input", p, "--output", self.out,
                                          "--min", "1"), "invalid prefix")

    def test_family_mismatch_refused(self):
        self.sentinel()
        p = self.put("g.json", doc([{"ipv4Prefix": "2001:db8::/32"}]))
        self.assert_refused(self.run_tool("--input", p, "--output", self.out,
                                          "--min", "1"), "is not IPv4")

    def test_entry_without_prefix_refused(self):
        self.sentinel()
        p = self.put("g.json", doc([{"foo": "bar"}]))
        self.assert_refused(self.run_tool("--input", p, "--output", self.out,
                                          "--min", "1"), "exactly one of")

    def test_bad_json_refused(self):
        self.sentinel()
        p = self.put("g.json", "{\"prefixes\": [")
        self.assert_refused(self.run_tool("--input", p, "--output", self.out,
                                          "--min", "1"), "not valid JSON")

    def test_missing_prefixes_array_refused(self):
        self.sentinel()
        p = self.put("g.json", {"creationTime": "x"})
        self.assert_refused(self.run_tool("--input", p, "--output", self.out,
                                          "--min", "1"), "prefixes")

    # --- prefix breadth: never a whole-Internet "crawler range" -------------
    def test_too_broad_prefixes_refused(self):
        for bad, needle in (("0.0.0.0/0", "broader than /16 (--max-v4-prefix)"),
                            ("128.0.0.0/1", "broader than /16"),
                            ("66.248.0.0/15", "broader than /16"),
                            ("::/0", "broader than /32 (--max-v6-prefix)"),
                            ("8000::/1", "broader than /32"),
                            ("2001:4800::/31", "broader than /32")):
            with self.subTest(prefix=bad):
                self.sentinel()
                key = "ipv6Prefix" if ":" in bad else "ipv4Prefix"
                p = self.put("g.json", doc([{"ipv4Prefix": "192.0.2.0/24"},
                                            {key: bad}]))
                self.assert_refused(self.run_tool("--input", p, "--output",
                                                  self.out, "--min", "1"), needle)

    def test_breadth_limits_inclusive_and_configurable(self):
        p = self.put("g.json", doc([{"ipv4Prefix": "66.249.0.0/16"},
                                    {"ipv6Prefix": "2001:db8::/32"}]))
        r = self.run_tool("--input", p, "--output", self.out, "--min", "1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.cidrs(), ["66.249.0.0/16", "2001:db8::/32"])

        p = self.put("g8.json", doc([{"ipv4Prefix": "10.0.0.0/8"}]))
        self.sentinel()
        self.assert_refused(self.run_tool("--input", p, "--output", self.out,
                                          "--min", "1"), "broader than /16")
        r = self.run_tool("--input", p, "--output", self.out, "--min", "1",
                          "--max-v4-prefix", "8")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.cidrs(), ["10.0.0.0/8"])

    def test_breadth_option_range_is_usage_error(self):
        p = self.put("g.json", doc([{"ipv4Prefix": "192.0.2.0/24"}]))
        for opt, val in (("--max-v4-prefix", "33"), ("--max-v4-prefix", "-1"),
                         ("--max-v6-prefix", "129")):
            with self.subTest(opt=opt, val=val):
                r = self.run_tool("--input", p, "--output", self.out, opt, val)
                self.assertEqual(r.returncode, 2)
                self.assertFalse(os.path.exists(self.out))

    # --- host pinning (no network: refused before any connection) ---------
    def test_url_on_unlisted_host_refused_before_fetch(self):
        self.sentinel()
        for url in ("https://evil.example/ranges.json",
                    "https://developers.google.com.evil.example/x.json",
                    "http://developers.google.com/static/x.json"):
            with self.subTest(url=url):
                r = self.run_tool("--url", url, "--output", self.out,
                                  "--min", "1", "--timeout", "1")
                self.assert_refused(r, "refusing")
                self.assertNotIn("fetch failed", r.stderr)

    def test_allow_host_with_input_is_usage_error(self):
        p = self.put("g.json", doc([{"ipv4Prefix": "192.0.2.0/24"}]))
        r = self.run_tool("--input", p, "--allow-host", "example.net",
                          "--output", self.out)
        self.assertEqual(r.returncode, 2)


class UnchangedOutputTest(ToolCase):
    """An unchanged prefix set leaves --output untouched (bytes AND mtime), so
    a cron wrapper can reload nginx only when the file really changed."""

    OLD = 1000000000            # a fixed past mtime: any rewrite would bump it

    def read_bytes(self):
        with open(self.out, "rb") as f:
            return f.read()

    def age(self):
        os.utime(self.out, (self.OLD, self.OLD))

    def mtime(self):
        return os.stat(self.out).st_mtime

    def no_temp_files(self):
        self.assertEqual(sorted(n for n in os.listdir(self.dir)
                                if n.startswith(".regen-verified-crawler.")), [])

    def test_identical_second_run_leaves_file_untouched(self):
        p = self.put("g.json", doc([{"ipv4Prefix": "192.0.2.0/24"},
                                    {"ipv6Prefix": "2001:db8::/32"}]))
        r = self.run_tool("--input", p, "--output", self.out, "--min", "1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("wrote 2 prefixes", r.stderr)
        self.age()
        before = self.read_bytes()

        r = self.run_tool("--input", p, "--output", self.out, "--min", "1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("regen-verified-crawler: unchanged (2 prefixes), %s left as is"
                      % self.out, r.stderr)
        self.assertNotIn("wrote", r.stderr)
        self.assertEqual(self.read_bytes(), before)
        self.assertEqual(self.mtime(), self.OLD)
        self.no_temp_files()

    def test_changed_prefix_set_rewrites(self):
        p = self.put("g.json", doc([{"ipv4Prefix": "192.0.2.0/24"}]))
        r = self.run_tool("--input", p, "--output", self.out, "--min", "1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.age()

        p = self.put("g.json", doc([{"ipv4Prefix": "192.0.2.0/24"},
                                    {"ipv4Prefix": "198.51.100.0/24"}]))
        r = self.run_tool("--input", p, "--output", self.out, "--min", "1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("wrote 2 prefixes", r.stderr)
        self.assertNotIn("unchanged", r.stderr)
        self.assertEqual(self.cidrs(), ["192.0.2.0/24", "198.51.100.0/24"])
        self.assertNotEqual(self.mtime(), self.OLD)

        # a removed prefix is a change too
        self.age()
        p = self.put("g.json", doc([{"ipv4Prefix": "198.51.100.0/24"}]))
        r = self.run_tool("--input", p, "--output", self.out, "--min", "1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.cidrs(), ["198.51.100.0/24"])
        self.assertNotEqual(self.mtime(), self.OLD)

    def test_same_prefixes_different_header_left_alone(self):
        old = ("# hand-made or older header, different source list\n"
               "# source: something-else (creationTime 2020-01-01, 9 prefixes)\n"
               "\n"
               "192.0.2.0/24\n"
               "  2001:db8::/32  \n")
        with open(self.out, "w", encoding="ascii") as f:
            f.write(old)
        self.age()
        p = self.put("g.json", doc([{"ipv6Prefix": "2001:db8::/32"},
                                    {"ipv4Prefix": "192.0.2.0/24"}],
                                   ctime="2026-12-07T00:00:00.000000"))
        r = self.run_tool("--input", p, "--output", self.out, "--min", "1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("unchanged (2 prefixes)", r.stderr)
        with open(self.out, encoding="ascii") as f:
            self.assertEqual(f.read(), old)
        self.assertEqual(self.mtime(), self.OLD)

    def test_unreadable_existing_file_is_rewritten(self):
        # non-ASCII content -> cannot compare -> write as usual
        with open(self.out, "wb") as f:
            f.write(b"# \xff\xfe\n192.0.2.0/24\n")
        p = self.put("g.json", doc([{"ipv4Prefix": "192.0.2.0/24"}]))
        r = self.run_tool("--input", p, "--output", self.out, "--min", "1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("wrote 1 prefixes", r.stderr)
        self.assertIn(b"# generated-at: ", self.read_bytes())

    def test_refused_run_leaves_differing_file_untouched(self):
        old = "# old\n\n203.0.113.0/24\n"
        with open(self.out, "w", encoding="ascii") as f:
            f.write(old)
        self.age()
        p = self.put("g.json", doc([{"ipv4Prefix": "192.0.2.0/24"}]))
        r = self.run_tool("--input", p, "--output", self.out)      # --min 50
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("< --min 50", r.stderr)
        self.assertNotIn("unchanged", r.stderr)
        with open(self.out, encoding="ascii") as f:
            self.assertEqual(f.read(), old)
        self.assertEqual(self.mtime(), self.OLD)
        self.no_temp_files()

        # ... and an invalid download, even one whose valid part matches
        p = self.put("g.json", doc([{"ipv4Prefix": "203.0.113.0/24"},
                                    {"ipv4Prefix": "0.0.0.0/0"}]))
        r = self.run_tool("--input", p, "--output", self.out, "--min", "1")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("broader than /16", r.stderr)
        self.assertNotIn("unchanged", r.stderr)
        with open(self.out, encoding="ascii") as f:
            self.assertEqual(f.read(), old)
        self.assertEqual(self.mtime(), self.OLD)


class PinnedRedirectTest(unittest.TestCase):
    """The redirect handler and URL check, driven in-process (no network)."""

    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("regen_vc", TOOL)
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)

    def redirect(self, allowed, newurl,
                 src="https://developers.google.com/search/apis/ipranges/googlebot.json"):
        h = self.mod.PinnedRedirectHandler(frozenset(allowed))
        req = urllib.request.Request(src)
        return h.redirect_request(req, None, 301, "Moved", {}, newurl)

    def test_redirect_to_default_host_followed(self):
        r = self.redirect(self.mod.DEFAULT_HOSTS,
                          "https://developers.google.com/static/crawling/ipranges/common-crawlers.json")
        self.assertEqual(r.full_url,
                         "https://developers.google.com/static/crawling/ipranges/common-crawlers.json")

    def test_relative_redirect_stays_on_host(self):
        r = self.redirect(self.mod.DEFAULT_HOSTS, "/static/other.json")
        self.assertEqual(r.full_url, "https://developers.google.com/static/other.json")

    def test_redirect_to_other_host_refused(self):
        for target in ("https://evil.example/ranges.json",
                       "https://www.bing.com.evil.example/x.json",
                       "http://developers.google.com/static/x.json"):
            with self.subTest(target=target):
                with self.assertRaises(self.mod.RegenError) as cm:
                    self.redirect(self.mod.DEFAULT_HOSTS, target)
                self.assertIn("redirected (301) to a refused target", str(cm.exception))

    def test_allow_host_extends_the_pin(self):
        allowed = set(self.mod.DEFAULT_HOSTS) | {"mirror.example"}
        r = self.redirect(allowed, "https://mirror.example/ranges.json")
        self.assertEqual(r.full_url, "https://mirror.example/ranges.json")

    def test_check_url_host_case_insensitive(self):
        self.assertEqual(self.mod.check_url("https://WWW.Bing.COM/toolbox/bingbot.json",
                                            frozenset(self.mod.DEFAULT_HOSTS)),
                         "https://WWW.Bing.COM/toolbox/bingbot.json")


class UsageTest(ToolCase):
    # --- usage --------------------------------------------------------------
    def test_input_with_bing_is_usage_error(self):
        p = self.put("g.json", doc([{"ipv4Prefix": "192.0.2.0/24"}]))
        r = self.run_tool("--input", p, "--bing", "--output", self.out)
        self.assertEqual(r.returncode, 2)
        self.assertFalse(os.path.exists(self.out))

    def test_output_required(self):
        p = self.put("g.json", doc([{"ipv4Prefix": "192.0.2.0/24"}]))
        r = self.run_tool("--input", p)
        self.assertEqual(r.returncode, 2)

    # --- named source presets: CLI surface (subprocess, no network) ---------
    def test_list_sources_needs_no_output(self):
        r = self.run_tool("--list-sources")
        self.assertEqual(r.returncode, 0, r.stderr)
        for name, (cls, url) in EXPECTED_PRESETS.items():
            with self.subTest(preset=name):
                line = [l for l in r.stdout.splitlines() if l.split()[:1] == [name]]
                self.assertEqual(len(line), 1, r.stdout)
                self.assertIn(cls, line[0].split())
                self.assertIn(url, line[0].split())
        # deliberately excluded sources are never offered
        self.assertNotIn("user-triggered-fetchers", r.stdout)
        self.assertNotIn("amazon", r.stdout.lower())

    def test_unknown_source_is_usage_error_listing_names(self):
        r = self.run_tool("--source", "nosuchbot", "--output", self.out)
        self.assertEqual(r.returncode, 2)
        self.assertIn("nosuchbot", r.stderr)
        for name in ("google", "openai-gptbot", "crawler", "ai_crawler"):
            self.assertIn(name, r.stderr)
        self.assertFalse(os.path.exists(self.out))

    def test_input_with_source_is_usage_error(self):
        p = self.put("g.json", doc([{"ipv4Prefix": "192.0.2.0/24"}]))
        r = self.run_tool("--input", p, "--source", "google", "--output", self.out)
        self.assertEqual(r.returncode, 2)
        self.assertFalse(os.path.exists(self.out))


# name -> (class, url): the reviewed preset table, pinned so a silent URL edit
# (or a sneaked-in extra source) fails the suite.
EXPECTED_PRESETS = {
    "google":              ("crawler",    "https://developers.google.com/static/crawling/ipranges/common-crawlers.json"),
    "google-special":      ("crawler",    "https://developers.google.com/static/crawling/ipranges/special-crawlers.json"),
    "bing":                ("crawler",    "https://www.bing.com/toolbox/bingbot.json"),
    "applebot":            ("crawler",    "https://search.developer.apple.com/applebot.json"),
    "duckduckbot":         ("crawler",    "https://duckduckgo.com/duckduckbot.json"),
    "seznam":              ("crawler",    "https://search.seznam.cz/ipranges/seznambot.json"),
    "openai-gptbot":       ("ai_crawler", "https://openai.com/gptbot.json"),
    "openai-searchbot":    ("ai_crawler", "https://openai.com/searchbot.json"),
    "openai-chatgpt-user": ("ai_crawler", "https://openai.com/chatgpt-user.json"),
    "openai-adsbot":       ("ai_crawler", "https://openai.com/adsbot.json"),
    "anthropic":           ("ai_crawler", "https://claude.com/crawling/bots.json"),
    "perplexity-bot":      ("ai_crawler", "https://www.perplexity.ai/perplexitybot.json"),
    "perplexity-user":     ("ai_crawler", "https://www.perplexity.ai/perplexity-user.json"),
    "duckassistbot":       ("ai_crawler", "https://duckduckgo.com/duckassistbot.json"),
    "commoncrawl":         ("ai_crawler", "https://index.commoncrawl.org/ccbot.json"),
    "mistral-user":        ("ai_crawler", "https://mistral.ai/mistralai-user-ips.json"),
    "mistral-index":       ("ai_crawler", "https://mistral.ai/mistralai-index-ips.json"),
    "google-agent":        ("ai_crawler", "https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json"),
    "claude-agent":        ("ai_crawler", "https://claude.com/.well-known/sail"),
}

# The real Anthropic SAIL file (https://claude.com/.well-known/sail), verbatim:
# public egress addresses of the Claude-Agent service.
SAIL_SAMPLE = """\
schema        = "draft-kelley-webbotauth-sail-00"
modified      = 2026-11-14T02:20:00Z
expires_after = 3600  # seconds

[[prefix_sets]]
name          = "agentic-browser-use"
# `exclusive=true` means that all traffic from these ranges will be documented in this file.
exclusive     = true
ipv4_prefixes = [
  "136.71.21.147",
  "34.31.25.14",
  "34.67.187.248",
  "34.71.122.171",
  "34.70.177.231",
  "34.66.255.143",
  "34.68.65.207",
  "34.171.207.92",
  "34.60.73.195",
  "153.61.208.16",
]
ipv6_prefixes = []

[[services]]
name        = "Claude-Agent"
# `exhaustive=true` means that all egress traffic from this service will originate from the prefixes listed in this section.
exhaustive  = true
prefix_sets = ["agentic-browser-use"]
"""

SAIL_SAMPLE_NETS = sorted(
    "136.71.21.147 34.31.25.14 34.67.187.248 34.71.122.171 34.70.177.231 "
    "34.66.255.143 34.68.65.207 34.171.207.92 34.60.73.195 153.61.208.16".split(),
    key=lambda a: tuple(int(o) for o in a.split(".")))


def sail_doc(v4=(), v6=(), schema="draft-kelley-webbotauth-sail-00"):
    """A minimal SAIL document with one prefix set (documentation ranges)."""
    q = lambda xs: ", ".join('"%s"' % x for x in xs)
    return ('schema = "%s"\nmodified = 2026-12-01T00:00:00Z\n\n'
            '[[prefix_sets]]\nname = "s"\nipv4_prefixes = [%s]\n'
            'ipv6_prefixes = [%s]\n' % (schema, q(v4), q(v6)))


class PresetTest(unittest.TestCase):
    """--source / --bing / --url selection and per-source host pinning, driven
    in-process with fetch() replaced by a recorder (no network)."""

    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("regen_vc_presets", TOOL)
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = os.path.join(self.tmp.name, "out.list")
        self.calls = []          # [(url, frozenset(allowed_hosts))]
        self.payload = {}        # url -> document (default: one unique /24)
        self.real_fetch = self.mod.fetch

        def fake_fetch(url, timeout, allowed_hosts):
            self.calls.append((url, frozenset(allowed_hosts)))
            n = len(self.calls)
            net = "10.%d.%d.0/24" % (n // 256, n % 256)
            if url == EXPECTED_PRESETS["claude-agent"][1]:
                d = self.payload.get(url, sail_doc([net]))
            else:
                d = self.payload.get(url, doc([{"ipv4Prefix": net}]))
            # a str payload is a raw (non-JSON) document, served as is
            return d.encode() if isinstance(d, str) else json.dumps(d).encode()

        self.mod.fetch = fake_fetch

    def tearDown(self):
        self.mod.fetch = self.real_fetch
        self.tmp.cleanup()

    def main(self, *args):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = self.mod.main(list(args) + ["--output", self.out, "--min", "1"])
        return rc, err.getvalue()

    def urls(self):
        return [u for u, _ in self.calls]

    def url(self, name):
        return EXPECTED_PRESETS[name][1]

    def host(self, name):
        return urllib.parse.urlsplit(self.url(name)).hostname

    # --- table ---------------------------------------------------------------
    def test_preset_table_is_exactly_the_reviewed_one(self):
        got = {n: (p.cls, p.url) for n, p in self.mod.PRESETS.items()}
        self.assertEqual(got, EXPECTED_PRESETS)
        for n, p in self.mod.PRESETS.items():
            with self.subTest(preset=n):
                self.assertTrue(p.url.startswith("https://"))
                self.assertEqual(p.host, urllib.parse.urlsplit(p.url).hostname)

    def test_groups_are_the_classes(self):
        for g in ("crawler", "ai_crawler"):
            with self.subTest(group=g):
                self.assertEqual(
                    list(self.mod.GROUPS[g]),
                    [n for n, (c, _) in EXPECTED_PRESETS.items() if c == g])
        self.assertEqual(set(self.mod.GROUPS), {"crawler", "ai_crawler"})

    # --- selection -------------------------------------------------------------
    def test_default_is_google_only(self):
        rc, err = self.main()
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.urls(), [self.url("google")])

    def test_bing_alias_keeps_google_default(self):
        rc, err = self.main("--bing")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.urls(), [self.url("google"), self.url("bing")])

    def test_source_replaces_default(self):
        rc, err = self.main("--source", "applebot")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.urls(), [self.url("applebot")])

    def test_source_repeatable_and_deduplicated(self):
        rc, err = self.main("--source", "seznam", "--source", "crawler",
                            "--source", "seznam", "--bing")
        self.assertEqual(rc, 0, err)
        want = [self.url("seznam")] + [self.url(n) for n in self.mod.GROUPS["crawler"]
                                       if n != "seznam"]
        self.assertEqual(self.urls(), want)

    def test_group_crawler(self):
        rc, err = self.main("--source", "crawler")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.urls(), [v[1] for v in EXPECTED_PRESETS.values()
                                       if v[0] == "crawler"])

    def test_group_ai_crawler_and_header_class(self):
        rc, err = self.main("--source", "ai_crawler")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.urls(), [v[1] for v in EXPECTED_PRESETS.values()
                                       if v[0] == "ai_crawler"])
        with open(self.out, encoding="ascii") as f:
            head = f.read()
        self.assertIn("waf_verified_bot ai_crawler", head)
        self.assertNotIn("waf_verified_bot crawler", head)

    def test_url_and_source_combine(self):
        u = "https://developers.google.com/static/other.json"
        rc, err = self.main("--url", u, "--source", "duckduckbot")
        self.assertEqual(rc, 0, err)
        self.assertEqual(sorted(self.urls()), sorted([u, self.url("duckduckbot")]))

    # --- per-source host pinning ---------------------------------------------
    def test_preset_allows_only_its_own_host(self):
        rc, err = self.main("--source", "openai-gptbot")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.calls, [(self.url("openai-gptbot"),
                                       frozenset({"openai.com"}))])

    def test_selecting_x_does_not_allow_y(self):
        rc, err = self.main("--source", "google", "--source", "anthropic")
        self.assertEqual(rc, 0, err)
        pins = dict(self.calls)
        self.assertEqual(pins[self.url("google")], frozenset({self.host("google")}))
        self.assertEqual(pins[self.url("anthropic")], frozenset({self.host("anthropic")}))

    def test_url_keeps_legacy_pin_without_preset_hosts(self):
        u = "https://www.bing.com/other.json"
        rc, err = self.main("--url", u, "--source", "mistral-user")
        self.assertEqual(rc, 0, err)
        pins = dict(self.calls)
        self.assertEqual(pins[u], frozenset(self.mod.DEFAULT_HOSTS))
        self.assertNotIn("mistral.ai", pins[u])
        self.assertNotIn("www.bing.com", pins[self.url("mistral-user")])

    def test_url_on_preset_host_still_needs_allow_host(self):
        # selecting a preset does not open its host to arbitrary --url paths
        # that are pinned only to the legacy defaults
        rc, err = self.main("--url", "https://openai.com/other.json",
                            "--source", "openai-gptbot")
        self.assertEqual(rc, 1)
        self.assertIn("refusing host 'openai.com'", err)
        self.assertEqual(self.calls, [])          # refused before any fetch

    def test_allow_host_extends_every_source(self):
        rc, err = self.main("--source", "bing", "--allow-host", "Mirror.Example.")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.calls, [(self.url("bing"),
                                       frozenset({"www.bing.com", "mirror.example"}))])

    def test_preset_refusal_leaves_output_untouched(self):
        with open(self.out, "w", encoding="ascii") as f:
            f.write("SENTINEL\n")
        self.payload[self.url("commoncrawl")] = doc([{"ipv4Prefix": "0.0.0.0/0"}])
        rc, err = self.main("--source", "ai_crawler")
        self.assertEqual(rc, 1)
        self.assertIn("broader than /16", err)
        with open(self.out, encoding="ascii") as f:
            self.assertEqual(f.read(), "SENTINEL\n")

    # --- google-agent (Google-Agent, user-triggered-agents.json) -----------------
    def test_google_agent_is_ai_crawler_pinned_to_google_host(self):
        p = self.mod.PRESETS["google-agent"]
        self.assertEqual(p.cls, "ai_crawler")
        self.assertIn("google-agent", self.mod.GROUPS["ai_crawler"])
        self.assertNotIn("google-agent", self.mod.GROUPS["crawler"])
        # only the Google-owned agents file; never the tenant-space fetchers set
        self.assertNotIn("user-triggered-fetchers", p.url)
        rc, err = self.main("--source", "google-agent")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.calls, [(self.url("google-agent"),
                                       frozenset({"developers.google.com"}))])
        with open(self.out, encoding="ascii") as f:
            self.assertIn("waf_verified_bot ai_crawler", f.read())

    def test_google_agent_uses_the_google_schema_parser(self):
        # Google-style document, IPv6-heavy like the real file (RFC 3849/5737)
        self.payload[self.url("google-agent")] = doc([
            {"ipv6Prefix": "2001:db8:10::/48"},
            {"ipv6Prefix": "2001:db8:2::/64"},
            {"ipv4Prefix": "192.0.2.0/24"},
        ], ctime="2026-12-01T00:00:00.000000")
        rc, err = self.main("--source", "google-agent")
        self.assertEqual(rc, 0, err)
        with open(self.out, encoding="ascii") as f:
            lines = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        self.assertEqual(lines, ["192.0.2.0/24", "2001:db8:2::/64", "2001:db8:10::/48"])

    def test_google_agent_bad_prefix_fails_closed(self):
        with open(self.out, "w", encoding="ascii") as f:
            f.write("SENTINEL\n")
        for bad in ({"ipv6Prefix": "2001:db8::1/64"},       # host bits
                    {"ipv6Prefix": "192.0.2.0/24"},          # family mismatch
                    {"ipv6Prefix": "2001:d00::/24"}):        # broader than /32
            with self.subTest(entry=bad):
                self.payload[self.url("google-agent")] = doc(
                    [{"ipv6Prefix": "2001:db8:10::/48"}, bad])
                rc, err = self.main("--source", "google-agent")
                self.assertEqual(rc, 1, err)
                with open(self.out, encoding="ascii") as f:
                    self.assertEqual(f.read(), "SENTINEL\n")

    # --- claude-agent (Anthropic SAIL file, claude.com/.well-known/sail) -------
    def outlines(self):
        with open(self.out, encoding="ascii") as f:
            return [l.strip() for l in f if l.strip() and not l.startswith("#")]

    def sentinel(self):
        with open(self.out, "w", encoding="ascii") as f:
            f.write("SENTINEL\n")

    def assert_sentinel(self):
        with open(self.out, encoding="ascii") as f:
            self.assertEqual(f.read(), "SENTINEL\n")

    def test_claude_agent_is_ai_crawler_pinned_to_claude_host(self):
        p = self.mod.PRESETS["claude-agent"]
        self.assertEqual(p.cls, "ai_crawler")
        self.assertEqual(p.fmt, "sail")
        # every other preset stays on the JSON parser
        self.assertEqual({n for n, q in self.mod.PRESETS.items() if q.fmt != "json"},
                         {"claude-agent"})
        # ai_crawler group: right after google-agent
        g = list(self.mod.GROUPS["ai_crawler"])
        self.assertEqual(g[g.index("google-agent") + 1], "claude-agent")
        self.assertNotIn("claude-agent", self.mod.GROUPS["crawler"])
        self.payload[self.url("claude-agent")] = SAIL_SAMPLE
        rc, err = self.main("--source", "claude-agent")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.calls, [(self.url("claude-agent"),
                                       frozenset({"claude.com"}))])
        self.assertEqual(self.outlines(), [a + "/32" for a in SAIL_SAMPLE_NETS])
        with open(self.out, encoding="ascii") as f:
            head = f.read()
        self.assertIn("waf_verified_bot ai_crawler", head)
        self.assertIn("(creationTime 2026-11-14T02:20:00Z, 10 prefixes)", head)

    def test_sail_real_fixture_parses_to_ten_host_prefixes(self):
        ctime, nets = self.mod.parse(SAIL_SAMPLE.encode(), "sail", 16, 32, "sail")
        self.assertEqual(ctime, "2026-11-14T02:20:00Z")
        self.assertEqual(len(nets), 10)
        self.assertTrue(all(n.version == 4 and n.prefixlen == 32 for n in nets))
        self.assertEqual(sorted(str(n.network_address) for n in nets),
                         sorted(SAIL_SAMPLE_NETS))

    def test_sail_toml_subset_values(self):
        t = self.mod.parse_sail_toml(SAIL_SAMPLE, "sail")
        self.assertEqual(t["schema"], "draft-kelley-webbotauth-sail-00")
        self.assertEqual(t["modified"], "2026-11-14T02:20:00Z")    # kept as string
        self.assertEqual(t["expires_after"], 3600)
        self.assertEqual(len(t["prefix_sets"]), 1)
        self.assertIs(t["prefix_sets"][0]["exclusive"], True)
        self.assertEqual(t["prefix_sets"][0]["ipv6_prefixes"], [])
        self.assertEqual(t["services"], [{"name": "Claude-Agent", "exhaustive": True,
                                          "prefix_sets": ["agentic-browser-use"]}])

    def test_sail_hash_inside_string_is_not_a_comment(self):
        t = self.mod.parse_sail_toml(
            'schema = "draft-kelley-webbotauth-sail-00"  # trailing\n'
            '[[prefix_sets]]\n'
            'name = "a#b # not a comment"   # but this is\n'
            "ipv4_prefixes = [ # opening comment\n"
            '  "192.0.2.1", # one\n'
            '  "it\'s#fine",\n'
            "]  # closing comment\n", "t")
        self.assertEqual(t["prefix_sets"][0]["name"], "a#b # not a comment")
        self.assertEqual(t["prefix_sets"][0]["ipv4_prefixes"],
                         ["192.0.2.1", "it's#fine"])

    def test_sail_all_prefix_sets_taken_and_normalised(self):
        text = sail_doc(["192.0.2.1", "198.51.100.0/24"], ["2001:db8::1"]) + (
            '\n[[prefix_sets]]\nname = "unreferenced"\n'
            'ipv4_prefixes = ["203.0.113.7"]\nipv6_prefixes = ["2001:db8:1::/48"]\n'
            '\n[[services]]\nname = "Claude-Agent"\nprefix_sets = ["s"]\n')
        _, nets = self.mod.parse(text.encode(), "sail", 16, 32, "sail")
        self.assertEqual(sorted(map(str, nets)),
                         sorted(["192.0.2.1/32", "198.51.100.0/24", "203.0.113.7/32",
                                 "2001:db8::1/128", "2001:db8:1::/48"]))

    def test_sail_parser_rejections(self):
        base = 'schema = "draft-kelley-webbotauth-sail-00"\n'
        ok_set = '[[prefix_sets]]\nname = "s"\nipv4_prefixes = ["192.0.2.1"]\n'
        cases = (
            ("inline table", base + 'x = { a = "b" }\n' + ok_set, "inline table"),
            ("literal string", "schema = 'draft-kelley-webbotauth-sail-00'\n" + ok_set,
             "literal"),
            ("literal in array", base + ok_set + "ipv6_prefixes = ['2001:db8::1']\n",
             "literal"),
            ("unknown table", base + "[meta]\nx = 1\n" + ok_set, "table header"),
            ("unknown array table", base + "[[other]]\nx = 1\n" + ok_set, "table header"),
            ("unterminated array", base + '[[prefix_sets]]\nipv4_prefixes = [\n'
                                          '  "192.0.2.1",\n', "unterminated array"),
            ("duplicate key", base + ok_set + 'name = "again"\n', "duplicate key"),
            ("duplicate top key", base + base + ok_set, "duplicate key"),
            ("escape", base + '[[prefix_sets]]\nname = "a\\"b"\n'
                              'ipv4_prefixes = ["192.0.2.1"]\n', "escape"),
            ("unterminated string", base + '[[prefix_sets]]\nname = "abc\n', "unterminated string"),
            ("float", base + "x = 1.5\n" + ok_set, "unsupported value"),
            ("dotted key", base + "a.b = 1\n" + ok_set, "key"),
            ("non-string array element", base + '[[prefix_sets]]\nipv4_prefixes = [1]\n',
             "basic"),
            ("nested array", base + '[[prefix_sets]]\nipv4_prefixes = [["192.0.2.1"]]\n',
             "basic"),
            ("missing comma", base + '[[prefix_sets]]\nipv4_prefixes = ["192.0.2.1" "192.0.2.2"]\n',
             "array"),
            ("prefixes not an array", base + '[[prefix_sets]]\nipv4_prefixes = "192.0.2.1"\n',
             "not an array"),
            ("bad schema", sail_doc(["192.0.2.1"], schema="draft-other-00"), "schema"),
            ("missing schema", ok_set, "schema"),
            ("bad IP", sail_doc(["300.1.2.3"]), "invalid prefix"),
            ("garbage IP", sail_doc(["claude.com"]), "invalid prefix"),
            ("host bits", sail_doc(["192.0.2.1/24"]), "invalid prefix"),
            ("family mismatch", sail_doc(["2001:db8::1"]), "is not IPv4"),
            ("too broad", sail_doc(["10.0.0.0/8"]), "broader than /16"),
        )
        for name, text, needle in cases:
            with self.subTest(case=name):
                with self.assertRaises(self.mod.RegenError) as cm:
                    self.mod.parse(text.encode(), "sail", 16, 32, "sail")
                self.assertIn(needle, str(cm.exception))

    def test_claude_agent_bad_document_fails_closed(self):
        self.sentinel()
        for bad in ('schema = "draft-kelley-webbotauth-sail-00"\nx = {a = 1}\n',
                    sail_doc(["192.0.2.1"], schema="nope"),
                    sail_doc(["192.0.2.1", "300.1.2.3"]),
                    '{"prefixes": [{"ipv4Prefix": "192.0.2.0/24"}]}'):   # JSON, not SAIL
            with self.subTest(doc=bad):
                self.payload[self.url("claude-agent")] = bad
                rc, err = self.main("--source", "claude-agent")
                self.assertEqual(rc, 1, err)
                self.assert_sentinel()

    def test_claude_agent_zero_prefixes_refused(self):
        self.sentinel()
        for empty in (sail_doc(), 'schema = "draft-kelley-webbotauth-sail-00"\n'):
            with self.subTest(doc=empty):
                self.payload[self.url("claude-agent")] = empty
                rc, err = self.main("--source", "claude-agent")
                self.assertEqual(rc, 1, err)
                self.assertIn("no prefixes", err)
                self.assert_sentinel()

    def test_real_fetch_pins_redirect_to_preset_host(self):
        # the real fetch() builds its redirect handler from the per-source pin
        h = self.mod.PinnedRedirectHandler(frozenset({self.host("openai-gptbot")}))
        req = urllib.request.Request(self.url("openai-gptbot"))
        with self.assertRaises(self.mod.RegenError):
            h.redirect_request(req, None, 302, "Found", {},
                               "https://www.bing.com/toolbox/bingbot.json")


if __name__ == "__main__":
    unittest.main()
