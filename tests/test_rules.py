import unittest

from phishing_hunter import names, rules


class Names(unittest.TestCase):
    def test_split(self):
        self.assertEqual(names.split("a.b.example.co.uk")[:3], (["a", "b"], "example.co.uk", "co.uk"))
        self.assertEqual(names.split("shop.someone.pages.dev"), (["shop"], "someone.pages.dev", "pages.dev", True))
        self.assertIsNone(names.split("co.uk")[1])

    def test_defang_and_clean(self):
        self.assertEqual(names.defang("a.b\x1b.com"), "a[.]b?[.]com")
        self.assertEqual(names.clean("*.Example.COM."), "example.com")
        for bad in ("10.0.0.1", "no-dot", "a b.com", "-a.com", "a\n.com"):
            self.assertIsNone(names.clean(bad), bad)


class Rules(unittest.TestCase):
    def ids(self, host):
        m = rules.match(host)
        return None if m is None else (m.brand, [r[0] for r in m.reasons])

    def test_matches(self):
        for host, brand, first in (
                ("paypa1-secure.com", "paypal", "lookalike"),
                ("netfllx-help.com", "netflix", "lookalike"),
                ("netflx-help.com", "netflix", "typo"),
                ("linkedln-support.com", "linkedin", "lookalike"),
                ("paypal.com.evil-example.net", "paypal", "real-inside"),
                ("allegro.pl-oferta1.sbs", "allegro", "real-inside"),
                ("facebook-login.pages.dev", "facebook", "whole-word"),
                ("mymicrosoftteam.com", "microsoft", "inside"),
                ("chaselogin9.firebaseapp.com", "chase", "inside")):
            with self.subTest(host=host):
                self.assertTrue(rules.worth_a_look(host))
                brand_found, ids = self.ids(host)
                self.assertEqual((brand_found, ids[0]), (brand, first))

    def test_punycode_lookalike(self):
        host = "xn--" + "pаypal".encode("punycode").decode() + ".com"     # Cyrillic a
        self.assertTrue(rules.worth_a_look(host))
        self.assertEqual(self.ids(host)[0], "paypal")

    def test_left_alone(self):
        for host in ("paypal.com", "www.google.co.uk", "purchase.example.com", "pineapple.example.com",
                     "finance-news.com", "example.org", "octocat.github.io"):
            with self.subTest(host=host):
                self.assertIsNone(rules.match(host))

    def test_points(self):
        self.assertEqual(rules.match("paypa1-secure.com").points, 60)
        self.assertEqual(rules.match("facebook-login.pages.dev").points, 45)


if __name__ == "__main__":
    unittest.main()
