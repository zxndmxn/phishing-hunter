"""Keep the home network safe: steady pace, hard caps, stop on errors."""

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
