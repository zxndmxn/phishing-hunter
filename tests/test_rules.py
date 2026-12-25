import unittest

from phishing_hunter import names, rules
from phishing_hunter.score import ALERT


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
                ("paypa1-secure.example", "paypal", "lookalike"),
                ("netfllx-help.example", "netflix", "lookalike"),
                ("netflx-help.example", "netflix", "typo"),
                ("linkedln-support.example", "linkedin", "lookalike"),
                ("paypal.com.evil.example", "paypal", "real-inside"),
                ("allegro.pl-oferta1.example", "allegro", "real-inside"),
                ("facebook-login.pages.dev", "facebook", "whole-word"),
                ("mymicrosoftteam.example", "microsoft", "inside"),
                ("chaselogin9.firebaseapp.com", "chase", "inside")):
            with self.subTest(host=host):
                self.assertTrue(rules.worth_a_look(host))
                brand_found, ids = self.ids(host)
                self.assertEqual((brand_found, ids[0]), (brand, first))

    def test_punycode_lookalike(self):
        host = "xn--" + "pаypal".encode("punycode").decode() + ".example"     # Cyrillic a
        self.assertTrue(rules.worth_a_look(host))
        self.assertEqual(self.ids(host)[0], "paypal")

    def test_left_alone(self):
        for host in ("paypal.com", "www.google.co.uk", "purchase.example.com", "pineapple.example.com",
                     "finance-news.com", "example.org", "octocat.github.io"):
            with self.subTest(host=host):
                self.assertIsNone(rules.match(host))

    def test_points(self):
        self.assertEqual(rules.match("paypa1-secure.example").points, 60)
        self.assertEqual(rules.match("facebook-login.pages.dev").points, 65)

    def test_accidents(self):
        for host in ("rosaliegroup.com", "app13.example.com", "servicebayclaims.example"):
            self.assertIsNone(rules.match(host), host)
        self.assertIsNone(rules.match("paypay-support.example"))
        for host, brand in (("aliegro-oferta.example", "allegro"), ("paypai22.example", "paypal"),
                            ("accountprotectionmicros0ft.example", "microsoft"), ("mlcrosoftteam.example", "microsoft"),
                            ("loginmlcrosoftonline.example", "microsoft"), ("securepaypailogin.example", "paypal")):
            self.assertEqual(self.ids(host), (brand, ["lookalike"] + ["lure"] * ("account" in host or "login" in host)), host)


class Hosted(unittest.TestCase):
    """On a platform the visitor's own part of the name has to reach the cutoff alone."""

    def points(self, host):
        found = rules.match(host)
        return found.points if found else 0

    def test_brand_with_a_lure_alerts(self):
        for host in ("coinbase-help-log.pages.dev", "facebooklogin123.blogspot.com", "netfilx.pages.dev",
                     "help-coinbas-eng.pages.dev", "mail.verification-amaz0n-u8aw2.192-0-2-1.cpanel.site",
                     "instagram-change-password.weebly.com", "facebook.com.login.duckdns.org"):
            self.assertGreaterEqual(self.points(host), ALERT, host)

    def test_brand_alone_does_not(self):
        for host in ("facebook-three-xi.vercel.app", "netflixbysomeone.vercel.app", "cache.netflix.com.qzz.io",
                     "lcloud.pages.dev", "app13.pages.dev"):
            self.assertLess(self.points(host), ALERT, host)

    def test_platform_and_project_names_do_not(self):
        for host in ("someone-gmail-com-s-account.workers.dev", "google-oauth-relay.pages.dev",
                     "github-badge.someone.workers.dev", "netflix-login-clone.vercel.app"):
            self.assertLess(self.points(host), ALERT, host)

    def test_middle_of_a_word(self):
        self.assertGreaterEqual(self.points("loginmlcrosoftonlineauthentication.pages.dev"), ALERT)
        self.assertEqual(self.points("rosaliegroup.pages.dev"), 0)

    def test_weak_lure_beside_unrelated_words(self):
        for host in ("github-gist-updater.pages.dev", "garden-seo-help-google.pages.dev", "grappleservice.pages.dev",
                     "volxclaimnow.pages.dev", "securigarden-whatsapp.pages.dev", "googleauth.someone.workers.dev",
                     "someone12-outlook-account-3d41a0.workers.dev", "helpamazon.synology.me",
                     "support.apple.com.edgekey.net"):
            self.assertLess(self.points(host), ALERT, host)

    def test_misspelt_and_plain_fillers_still_alert(self):
        for host in ("help-coinbas-exttnsion.pages.dev", "bill-account-netflix-dashboard.pages.dev",
                     "microsoft-customer-support.pages.dev", "securechaseauth-sms.pages.dev",
                     "securing-netflix.pages.dev"):
            self.assertGreaterEqual(self.points(host), ALERT, host)

    def test_each_customer_is_an_owner(self):
        self.assertEqual(names.split("shop.weebly.com")[1:], ("shop.weebly.com", "weebly.com", True))
        self.assertEqual(names.split("a.my.canva.site")[1], "a.my.canva.site")


if __name__ == "__main__":
    unittest.main()
