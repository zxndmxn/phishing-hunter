"""Keep the home network safe: steady pace, hard caps, stop on errors."""

import threading
import time


class Stop(Exception):
    """Something looks wrong with the network or a server. End the run."""


class Pace:
    """At most per_minute calls a minute, evenly spaced, so there are no bursts."""

    def __init__(self, per_minute, clock=time.monotonic, sleep=time.sleep):
        self.gap = 60 / per_minute
        self.clock, self.sleep = clock, sleep
        self.next = clock()
        self.count = 0

    def wait(self):
        now = self.clock()
        if now < self.next:
            self.sleep(self.next - now)
            now = self.next
        self.next = max(now, self.next) + self.gap
        self.count += 1


class Breaker:
    """Raise Stop after a few failures in a row."""

    def __init__(self, limit=3):
        self.limit, self.row, self.total = limit, 0, 0

    def ok(self):
        self.row = 0

    def fail(self, what):
        self.row += 1
        self.total += 1
        if self.row >= self.limit:
            raise Stop(f"{self.row} network failures in a row, last one: {what}")


class Retries:
    """A shared allowance of second tries: a few an hour, each after a wait."""

    def __init__(self, per_hour=6, wait=30, clock=time.monotonic, sleep=time.sleep):
        self.per_hour, self.pause = per_hour, wait
        self.clock, self.sleep = clock, sleep
        self.used, self.total = [], 0
        self.lock = threading.Lock()

    def wait(self, what):
        """Wait before a second try, or raise Stop if this hour's are used up."""
        with self.lock:
            now = self.clock()
            self.used = [t for t in self.used if now - t < 3600]
            if len(self.used) >= self.per_hour:
                raise Stop(f"{what} (and {self.per_hour} retries were already used in the last hour)")
            self.used.append(now)
            self.total += 1
        self.sleep(self.pause)
