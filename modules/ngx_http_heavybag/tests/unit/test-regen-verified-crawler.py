#!/usr/bin/env python3
"""
Offline unit test for tools/regen-verified-crawler.py (python3 stdlib only).

Drives the generator as a subprocess with --input fixture JSON written to a
temp dir -- never touches the network. Run from run-unit-tests.sh (heavybag_unit)
or by hand:  python3 -I tests/unit/test-regen-verified-crawler.py -v
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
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


if __name__ == "__main__":
    unittest.main()
