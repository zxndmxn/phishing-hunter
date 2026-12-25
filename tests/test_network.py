"""Pacing, the log reader and the lookups, with nothing on the network."""

import gzip
import json
import tempfile
import unittest
from pathlib import Path

import dns.resolver

from phishing_hunter import cli, ctlog
from phishing_hunter.lookups import Lookups
from phishing_hunter.pace import Breaker, Pace, Retries, Stop


class Clock:
    def __init__(self):
        self.now, self.slept = 0.0, []

    def time(self):
        return self.now

    def sleep(self, s):
        self.slept.append(s)
        self.now += s


class Answer:
    def __init__(self, status, body, will_close=False):
        self.status, self.body, self.will_close = status, body, will_close

    def read(self, limit):
        return self.body[:limit]


class Server:
    """Stands in for HTTPSConnection: answers from a dict of path -> bytes."""

    def __init__(self, files, fail=None):
        self.files, self.connects, self.asked = files, 0, []
        self.fail = list(fail or [])        # one error for each request, then answers

    def __call__(self, host, timeout):
        return self

    def connect(self):
        self.connects += 1

    def close(self):
        pass

    def request(self, method, path, headers):
        self.asked.append(path)
        if self.fail:
            raise self.fail.pop(0)

    def getresponse(self):
        body = self.files.get(self.asked[-1])
        return Answer(429, b"") if body is None else Answer(200, body)


def tile(*entries):
    lines = "".join(json.dumps({"Timestamp": t, "DNS": names}) + "\n" for t, names in entries)
    return gzip.compress(lines.encode() + b"not json\n")


def fast():
    return Pace(10**9)


class Pacing(unittest.TestCase):
    def test_even_spacing_and_no_burst_after_a_pause(self):
        clock = Clock()
        pace = Pace(60, clock.time, clock.sleep)
        for _ in range(3):
            pace.wait()
        self.assertEqual(clock.slept, [1.0, 1.0])
        clock.now += 100
        pace.wait()
        pace.wait()
        self.assertEqual(clock.slept[2:], [1.0])

    def test_breaker(self):
        breaker = Breaker(3)
        breaker.fail("a")
        breaker.fail("b")
        breaker.ok()
        breaker.fail("c")
        breaker.fail("d")
        with self.assertRaises(Stop):
            breaker.fail("e")


class Reading(unittest.TestCase):
    def log(self, server):
        clock = Clock()
        self.slept = clock.slept
        return ctlog.Log("https://log.test/x/", pace=fast(), connect=server,
                         retries=Retries(clock=clock.time, sleep=clock.sleep))

    def test_tile_path(self):
        self.assertEqual(ctlog.tile_path(5), "005")
        self.assertEqual(ctlog.tile_path(1234067), "x001/x234/067")

    def test_one_connection_for_many_files(self):
        server = Server({"/x/tile/names/000": tile((5, ["a.com"])), "/x/tile/names/001": tile((6, ["b.com"]))})
        log = self.log(server)
        self.assertEqual(log.entries(0), ([(5, ["a.com"])], 1))
        log.entries(1)
        self.assertEqual(server.connects, 1)

    def test_one_second_try_after_a_wait(self):
        server = Server({"/x/a": b"body"}, fail=[TimeoutError()])
        self.assertEqual(self.log(server).get("a"), b"body")
        self.assertEqual((len(server.asked), server.connects, self.slept), (2, 2, [30]))

    def test_stops_at_the_second_failure_of_a_file(self):
        server = Server({"/x/a": b"body"}, fail=[TimeoutError(), ConnectionResetError()])
        with self.assertRaises(Stop):
            self.log(server).get("a")
        self.assertEqual(len(server.asked), 2)

    def test_an_error_answer_is_never_retried(self):
        server = Server({})
        with self.assertRaises(Stop):
            self.log(server).get("a")
        self.assertEqual((len(server.asked), self.slept), (1, []))

    def test_six_retries_an_hour(self):
        clock = Clock()
        retries = Retries(clock=clock.time, sleep=clock.sleep)
        for _ in range(6):
            retries.wait("x")
        with self.assertRaises(Stop):
            retries.wait("x")
        clock.now = 3601                    # the first one is now over an hour old
        retries.wait("x")
        self.assertEqual(retries.total, 7)

    def test_scan_keeps_the_day_and_can_go_on_later(self):
        state = {"first": 0, "next": 0, "last": 2, "certs": 0, "names": 0, "unreadable": 0, "kept": {}}
        first = {"/x/tile/names/000": tile((5, ["netfllx-help.example"]), (15, ["paypa1-secure.example", "*.paypa1-secure.example"]))}
        with self.assertRaises(Stop):
            ctlog.scan(self.log(Server(first)), 10, 20, state, lambda: None)
        self.assertEqual(state["next"], 1)
        rest = {"/x/tile/names/001": tile((16, ["www.paypa1-secure.example"]), (25, ["netfllx-help.example"]))}
        ctlog.scan(self.log(Server(rest)), 10, 20, state, lambda: None)
        self.assertEqual(state["kept"], {"paypa1-secure.example": 15, "www.paypa1-secure.example": 16})
        best = cli._best(state["kept"])
        self.assertEqual([(d, m.host, seen) for d, (m, seen) in best.items()],
                         [("paypa1-secure.example", "paypa1-secure.example", 15)])
        self.assertEqual(state["certs"], 2)

    def test_merge_refuses_an_unfinished_day(self):
        with tempfile.TemporaryDirectory() as folder, self.assertRaises(Stop):
            cli._merged(Path(folder))


class Resolver:
    def __init__(self, result):
        self.result = result

    def resolve(self, name, kind, search):
        if isinstance(self.result, Exception):
            raise self.result
        return [type("R", (), {"to_text": lambda self, v=v: v})() for v in self.result]


class Resolving(unittest.TestCase):
    def look(self, result):
        return Lookups(pace=fast(), resolver=Resolver(result))

    def test_states(self):
        self.assertEqual(self.look(["0.0.0.0"]).dns("a.com", "A")[0], "blocked")
        self.assertEqual(self.look(["1.2.3.4"]).dns("a.com", "A"), ("ok", ["1.2.3.4"]))
        self.assertEqual(self.look(dns.resolver.NXDOMAIN()).dns("a.com", "A")[0], "missing")
        self.assertEqual(self.look(dns.resolver.NoAnswer()).dns("a.com", "MX")[0], "empty")

    def test_stops_when_dns_keeps_failing(self):
        look = self.look(OSError("down"))
        with self.assertRaises(Stop):
            for _ in range(3):
                look.dns("a.com", "A")

    def test_default_cap(self):
        self.assertEqual(Lookups(resolver=Resolver([])).pace.gap, 1.0)


if __name__ == "__main__":
    unittest.main()
