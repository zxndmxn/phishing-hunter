"""Scoring, the report and the agent check, with made-up records."""

import json
import unittest
from datetime import datetime, timezone
from pathlib import Path

from phishing_hunter import agent, campaigns, evaluate, report, rules, score

RECORDED = Path(__file__).parent / "recorded"
SEEN = int(datetime(2026, 12, 23, tzinfo=timezone.utc).timestamp() * 1000)


class Look:
    def __init__(self, exists=True, created="2026-12-20T00:00:00+00:00", status=(), ns=("ns1.host.example.",),
                 a="ok", mx=("10 mx.host.example.",), wildcard=False):
        self.reg = {"exists": exists, "created": created, "status": list(status)}
        self.ns, self.a, self.mx, self.wildcard = list(ns), a, list(mx), wildcard

    def registry(self, domain):
        return self.reg

    def dns(self, name, kind):
        if kind == "A":
            return self.a, []
        found = self.ns if kind == "NS" else self.mx
        return ("ok" if found else "empty"), found

    def answers_everything(self, ending):
        return self.wildcard


def assess(host="netfllx-help.example", **kw):
    return score.assess(rules.match(host), SEEN, Look(**kw))


class Scoring(unittest.TestCase):
    def test_new_name_with_mail_alerts(self):
        r = assess()
        self.assertEqual((r["score"], r["alert"], r["presence"]), (90, True, "resolves"))

    def test_brand_name_servers_cancel(self):
        r = assess(ns=("a1.ns.netflix.com.",))
        self.assertEqual((r["score"], r["alert"], r["owned"]), (0, False, True))

    def test_name_server_that_only_ends_like_the_brand(self):
        self.assertFalse(assess(ns=("ns.evilnetflix.example.",))["owned"])

    def test_registered_but_not_resolving_is_possibly_blocked(self):
        for kw in ({"a": "missing"}, {"a": "blocked"}):
            self.assertEqual(assess(**kw)["presence"], "possibly blocked")

    def test_hold_and_unregistered(self):
        held = assess(a="missing", status=["server hold"])
        self.assertEqual(held["presence"], "suspended by the registry or registrar")
        self.assertEqual(assess(a="missing", exists=False, created=None)["presence"], "not registered")

    def test_wildcard_ending_proves_nothing(self):
        r = assess(wildcard=True)
        self.assertEqual((r["presence"], r["score"]), ("unknown", 80))


    def test_held_for_years(self):
        old = assess("lcloud-help.example", created="2014-01-01T00:00:00+00:00")
        self.assertFalse(old["alert"])
        self.assertTrue(assess("lcloud-help.example")["alert"])


class Campaigns(unittest.TestCase):
    def test_repeats_become_one_alert(self):
        hosts = ("olx-wallet-comua123.pages.dev", "olx-wallet-coua9987.pages.dev", "olxlogin.pages.dev",
                 "ebay-wallet-comua123.pages.dev")
        groups = campaigns.group([assess(h) for h in hosts])
        self.assertEqual([[r["host"] for r in g] for g in groups], [list(hosts[:2]), [hosts[2]], [hosts[3]]])
        text = report.many([assess(h) for h in hosts])
        self.assertIn("3 alerts covering 4 names", text)
        self.assertNotIn("pages.dev", text)


class Reporting(unittest.TestCase):
    def test_no_clickable_name(self):
        text = report.many([assess(), assess("facebook-login-help.pages.dev")])
        self.assertIn("netfllx-help[.]example", text)
        for bad in ("netfllx-help.example", "pages.dev", "http"):
            self.assertNotIn(bad, text)

    def test_recorded_answer(self):
        text = report.one(assess(), agent.Recorded(RECORDED))
        self.assertIn("Agent: likely imitation.", text)
        self.assertIn("(F1, F2)", text)

    def test_invented_fact_name_or_link_is_rejected(self):
        record = assess()
        facts = agent.numbered(record)
        good = json.loads(agent.Recorded(RECORDED).ask(agent.request(record)))
        for change in ({"facts": ["F99"]}, {"facts": []}, {"text": "See evil[.]com now."},
                       {"text": "Open http://x now."}):
            bad = json.loads(json.dumps(good))
            bad["why"][0].update(change)
            with self.assertRaises(agent.BadAnswer, msg=str(change)):
                agent.check(json.dumps(bad), facts)
        for text in ("nonsense", "[]", "{}"):
            with self.assertRaises(agent.BadAnswer):
                agent.check(text, facts)

    def test_request_has_no_tools_and_no_clickable_name(self):
        req = agent.request(assess())
        self.assertNotIn("tools", req)
        self.assertNotIn("netfllx-help.example", json.dumps(req))


class Measuring(unittest.TestCase):
    def test_counts(self):
        names = {"netfllx-help.example": "2026-12-23T00:00:00", "example.org": ""}
        result = evaluate.measure(names, SEEN, lambda m, seen: score.assess(m, seen, Look()))
        self.assertEqual((result["names"], result["noticed"], result["alerted"]), (2, 1, 1))


if __name__ == "__main__":
    unittest.main()
