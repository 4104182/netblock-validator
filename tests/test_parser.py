"""Contract tests for the offline parser."""

import unittest
from dataclasses import FrozenInstanceError

from netblock_validator.parser import Problem, Rule, normalize_domain, parse_line


class NormalizeDomainTests(unittest.TestCase):
    def test_ascii_case_root_dot_and_single_labels(self):
        self.assertEqual(normalize_domain("WWW.Example.ORG."), "www.example.org")
        self.assertEqual(normalize_domain("COM"), "com")
        self.assertEqual(normalize_domain("XN--BCHER-KVA.example"), "xn--bcher-kva.example")
        self.assertEqual(normalize_domain("123.ads.example"), "123.ads.example")

    def test_dns_length_boundaries(self):
        maximum = ".".join(["a" * 63] * 3 + ["z" * 61])
        self.assertEqual(normalize_domain(maximum + "."), maximum)
        for name in (maximum + "a", "a" * 64 + ".example"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                normalize_domain(name)

    def test_bad_labels_are_not_repaired(self):
        for name in (
            "",
            ".",
            ".ads.example",
            "ads..example",
            "ads.example..",
            "-a.example",
            "a-.example",
            "a_b.example",
            "a b.example",
            " ads.example",
            "ads.example\t",
            "user@example.org",
            "ads.example/path",
            "example.org:443",
            "*.example.org",
            "127.0.0.1",
            "127.1",
            "0x7f000001",
            "1234",
            "test.123.",
            "2001:db8::1",
            "[::1]",
            "xn--a.example",
            "xn--abc-.example",
            "bücher.example",
            "faß.example",
            "a。example",
            "K.example",
            "a\u200b.example",
            "ads.example\n",
        ):
            with self.subTest(name=name), self.assertRaises(ValueError):
                normalize_domain(name)


class ParseLineTests(unittest.TestCase):
    def assert_problem(self, line, expected_code, severity="error"):
        rules, problems = parse_line(line)
        self.assertEqual(rules, [])
        self.assertEqual([(p.code, p.severity) for p in problems], [(expected_code, severity)])

    def test_result_objects_are_immutable(self):
        rule = Rule("example.org")
        problem = Problem("invalid-rule", "error", "Invalid.")
        with self.assertRaises(FrozenInstanceError):
            rule.allow = True
        with self.assertRaises(FrozenInstanceError):
            problem.message = ""

    def test_empty_comments_and_headers(self):
        for line in (
            "",
            " \t\r\n",
            "# note",
            "## heading",
            "####",
            " ! Title: example",
            "; note",
            "[Adblock Plus 2.0]",
            "[Rule]",
        ):
            with self.subTest(line=line):
                self.assertEqual(parse_line(line), ([], []))

    def test_all_supported_domain_forms(self):
        for line in (
            " ads.EXAMPLE.\r\n",
            "ads.example\t# header in 日本語",
            "||Ads.example^",
            "ads.example ## note",
            "DOMAIN-SUFFIX,ads.example,REJECT",
            "domain, ads.EXAMPLE , Reject # comment",
        ):
            with self.subTest(line=line):
                self.assertEqual(parse_line(line), ([Rule("ads.example")], []))
        self.assertEqual(parse_line("@@||ok.example^"), ([Rule("ok.example", allow=True)], []))

    def test_hosts_preserve_aliases_and_duplicates(self):
        for marker in ("0.0.0.0", "127.0.0.1", "::", "::1", "0", "255.255.255.255"):
            with self.subTest(marker=marker):
                line = marker + "\ta.example B.EXAMPLE a.example # aliases"
                expected = [Rule("a.example"), Rule("b.example"), Rule("a.example")]
                self.assertEqual(parse_line(line), (expected, []))

    def test_hosts_boilerplate_is_ignored_only_in_hosts_rows(self):
        for line in (
            "127.0.0.1 localhost localhost.localdomain",
            "::1 localhost ip6-localhost ip6-loopback",
            "ff02::1 ip6-allnodes",
            "ff02::2 ip6-allrouters",
            "255.255.255.255 broadcasthost",
        ):
            with self.subTest(line=line):
                self.assertEqual(parse_line(line), ([], []))
        self.assertEqual(parse_line("127.0.0.1 localhost ads.example"), ([Rule("ads.example")], []))
        self.assertEqual(parse_line("localhost"), ([Rule("localhost")], []))

    def test_hosts_redirections_cannot_create_blocks(self):
        for line in ("192.0.2.25 ads.example", "2001:db8::1 a.example b.example"):
            with self.subTest(line=line):
                self.assert_problem(line, "hosts-redirect", "warning")

    def test_malformed_hosts_rows_are_rejected_whole(self):
        for line in (
            "0.0.0.0",
            "::1",
            "999.0.0.0 a.example",
            "not-an-ip a.example",
            "0.0.0.0 ok.example -bad.example",
            "127.0.0.1 good.example 192.0.2.1",
            "0.0.0.0 valid.example b..example",
            "::1%zone ads.example",
            "0.0.0.0 good.example bad.example/path",
            "0.0.0.0 good.example bad,test",
        ):
            with self.subTest(line=line):
                self.assert_problem(line, "invalid-hosts")

    def test_no_scope_expansion_of_unsupported_rules(self):
        for line in (
            "||ads.example^$third-party",
            "||ads.example^$important",
            "@@||ads.example^$script",
            "||ads.example/path^",
            "||*.example^",
            "||ads.example:443^",
            "https://ads.example/",
            "example.org##.banner",
            "example.org#@#.banner",
            "example.org #?#.banner",
            "example.org#fragment",
            "##.banner",
            "!#include hosts.txt",
            "@@ads.example",
            "/ads[0-9]+/",
            "DOMAIN,ads.example,Proxy",
            "DOMAIN,ads.example,Direct",
            "IP-CIDR,192.0.2.0/24,Reject",
            "DOMAIN-KEYWORD,ads,Reject",
        ):
            with self.subTest(line=line):
                self.assert_problem(line, "unsupported-rule", "warning")

    def test_incomplete_rules_are_errors(self):
        for line in (
            "||ads.example",
            "@@||ads.example",
            "||^",
            "||ads.example^^",
            "DOMAIN-SUFFIX,ads.example",
            "DOMAIN,,REJECT",
            "DOMAIN,x.example,Reject,no-resolve",
        ):
            with self.subTest(line=line):
                self.assert_problem(line, "invalid-rule")

    def test_invalid_names_in_all_formats(self):
        for line in (
            "-bad.example",
            "xn--a.example",
            "||a..b^",
            "@@|| bücher.example^",
            "DOMAIN,a..b,REJECT",
        ):
            with self.subTest(line=line):
                self.assert_problem(line, "invalid-domain")

    def test_diagnostics_do_not_echo_untrusted_input(self):
        for char in ("\x00", "\x1b", "\r", "\n", "\x0b", "\x7f", "\u0085", "\u2028", "\u2029"):
            with self.subTest(char=char):
                self.assert_problem("a.example" + char + "b.example", "invalid-character")
        for line in ("private@internal.example", "-private.example", "||private.example^$3p"):
            rules, problems = parse_line(line)
            self.assertEqual(rules, [])
            self.assertEqual(len(problems), 1)
            self.assertNotIn("private", problems[0].message)
            self.assertTrue(problems[0].message.isprintable())


if __name__ == "__main__":
    unittest.main()
