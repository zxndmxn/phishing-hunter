"""The demo, and names that try to steer the terminal."""

import contextlib
import io
import json
import socket
import unittest
from unittest import mock

from phishing_hunter import cli, ctlog, demo, names, report, rules, score
from phishing_hunter.pace import Pace, Stop

from test_network import Server, tile
from test_score import SEEN, Look


def punycode(label):
    return "xn--" + label.encode("punycode").decode()


class Demo(unittest.TestCase):
    def test_shows_an_alert_a_campaign_and_ignored_names_without_network(self):
        out = io.StringIO()
        refuse = mock.Mock(side_effect=AssertionError("the demo used the network"))
        with (mock.patch.object(socket, "socket", refuse), mock.patch.object(socket, "getaddrinfo", refuse),
              contextlib.redirect_stdout(out)):
            self.assertEqual(cli.main(["demo"]), 0)
        text = out.getvalue()
        self.assertIn("2 alerts covering 4 names", text)
        self.assertIn("netfllx-help[.]example   90/100", text)
        self.assertIn("Same campaign: 2 more, such as paypa1-login-02[.]example", text)
        self.assertEqual(text.count("Agent: likely imitation."), 2)
        self.assertIn("pineapple-recipes[.]example", text.split("Ignored")[1])
        self.assertNotIn(".example", text.replace("[.]example", ""))

    def test_every_name_has_a_reserved_ending(self):
        data = json.loads((names.DATA / "demo.json").read_text())
        for name in (*data["names"], *data["records"], *data["answers"]):
            self.assertTrue(name.endswith(".example"), name)


class Terminal(unittest.TestCase):
    """Escape, C1 and right-to-left characters must never reach the screen."""

    def test_raw_control_characters_are_dropped_when_read(self):
        bad = ["paypa1\x1b[31m-login.example", "paypa1-login.example\n", "paypa1\r-login.example",
               "paypa1\x07-login.example", "paypa1\x9b31m-login.example", "paypa1\u202e-login.example"]
        server = Server({"/x/tile/names/000": tile((5, bad))})
        log = ctlog.Log("https://log.test/x/", pace=Pace(10**9), connect=server)
        state = {"first": 0, "next": 0, "last": 1, "certs": 0, "names": 0, "unreadable": 0, "kept": {}}
        ctlog.scan(log, 0, 10, state, lambda: None)
        self.assertEqual((state["names"], state["kept"]), (len(bad), {}))

    def test_control_characters_hidden_in_punycode(self):
        for hidden in ("\x9b", "\x9d", "\x85", "\u202e", "\u2066", "\u200b", "\u2028"):
            with self.subTest(hidden=ascii(hidden)):
                host = names.clean(punycode(f"paypa1{hidden}x-login") + ".example")
                self.assertIsNotNone(host)
                found = rules.match(host)
                self.assertIn(hidden, found.reasons[0][2])      # it does get as far as the reason
                text = report.many([score.assess(found, SEEN, Look())])
                self.assertIn("1 alerts", text)
                self.assertEqual([c for c in text if c != "\n" and not c.isprintable()], [])

    def test_error_text_from_a_server(self):
        err = io.StringIO()
        with (mock.patch.object(cli, "_read", side_effect=Stop("bad \x1b]0;title\x07 answer")),
              contextlib.redirect_stderr(err)):
            self.assertEqual(cli.main(["report", "2026-12-22"]), 2)
        self.assertEqual(err.getvalue(), "stopped: bad ?]0;title? answer\n")


if __name__ == "__main__":
    unittest.main()
