"""Read host names from Let's Encrypt's two certificate logs.

The logs publish small "names" files, one per 256 certificates. Reading them needs
about a twentieth of the traffic of the certificates themselves.
"""

import http.client
import json
import zlib
from urllib.parse import urlsplit

from . import __version__
from .names import clean, split
from .pace import Pace, Retries, Stop
from .rules import match, worth_a_look

LOGS = {
    "sycamore": "https://mon.sycamore.ct.letsencrypt.org/2027h1/",
    "willow": "https://mon.willow.ct.letsencrypt.org/2027h1/",
}
PER_MINUTE = 1200        # requests to one log, over one connection
MAX_RECONNECTS = 150     # the logs close a connection politely after about 1,000 files
MAX_FILE = 8 * 1024 * 1024


def tile_path(n):
    path, n = f"{n % 1000:03d}", n // 1000
    while n:
        path, n = f"x{n % 1000:03d}/{path}", n // 1000
    return path


class Dropped(Exception):
    """The connection failed before a whole answer arrived."""


class Log:
    """One log over one reused connection.

    A file whose connection fails gets one second try, after a wait. A second failure,
    or any answer other than HTTP 200, stops the run.
    """

    def __init__(self, url, pace=None, connect=http.client.HTTPSConnection, retries=None):
        parts = urlsplit(url)
        self.base = parts.path
        self.conn = connect(parts.netloc, timeout=20)
        self.conn.auto_open = 0          # never reconnect behind our back
        self.pace = pace or Pace(PER_MINUTE)
        self.retries = retries or Retries()
        self.open, self.connections, self.bytes = False, 0, 0

    def get(self, path):
        try:
            return self._get(path)
        except Dropped as error:
            self.retries.wait(str(error))
        try:
            return self._get(path)
        except Dropped as error:
            raise Stop(f"{error} (second failure for this file)") from None

    def _get(self, path):
        self.pace.wait()
        try:
            if not self.open:
                self.connections += 1
                if self.connections > MAX_RECONNECTS:
                    raise Stop("the log keeps closing the connection")
                self.conn.connect()
                self.open = True
            self.conn.request("GET", self.base + path, headers={
                "User-Agent": f"phishing-hunter/{__version__}", "Accept-Encoding": "gzip"})
            answer = self.conn.getresponse()
            closing = answer.will_close
            body = answer.read(MAX_FILE + 1)
        except (OSError, http.client.HTTPException) as error:
            self.conn.close()
            self.open = False
            raise Dropped(f"{path}: {type(error).__name__}: {error}") from None
        if closing:
            self.conn.close()
            self.open = False
        self.bytes += len(body)
        if answer.status != 200:
            raise Stop(f"{path}: the log answered HTTP {answer.status}")
        if body[:2] == b"\x1f\x8b":
            try:
                unpack = zlib.decompressobj(31)
                body = unpack.decompress(body, MAX_FILE + 1)
            except zlib.error:
                raise Stop(f"{path}: damaged file") from None
        if len(body) > MAX_FILE:
            raise Stop(f"{path}: file is too large")
        return body

    def full_tiles(self):
        try:
            return int(self.get("checkpoint").split(b"\n")[1]) // 256
        except (IndexError, ValueError):
            raise Stop("the log's checkpoint could not be read") from None

    def entries(self, n):
        """[(milliseconds, [names])] for one file, and how many lines were unreadable."""
        out, bad = [], 0
        for line in self.get("tile/names/" + tile_path(n)).splitlines():
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
                names = entry.get("DNS") or []
                out.append((int(entry["Timestamp"]), [n for n in names if isinstance(n, str)]))
            except (ValueError, KeyError, TypeError, AttributeError):
                bad += 1
        return out, bad

    def first_tile_at(self, when, high):
        """The first file that starts at or after a time, by halving."""
        low = 0
        while low < high:
            middle = (low + high) // 2
            entries, _ = self.entries(middle)
            if entries and entries[0][0] < when:
                low = middle + 1
            else:
                high = middle
        return low


def scan(log, start, end, state, save, every=500):
    """Read files from start time to end time and keep the names worth scoring.

    state is a plain dict that save() writes out, so a stopped run can go on later.
    """
    if "next" not in state:
        full = log.full_tiles()
        first = max(log.first_tile_at(start, full) - 1, 0)
        last = min(log.first_tile_at(end, full) + 1, full)
        state.update(first=first, next=first, last=last, certs=0, names=0, unreadable=0, kept={})
    try:
        while state["next"] < state["last"]:
            entries, bad = log.entries(state["next"])
            state["unreadable"] += bad
            for when, names in entries:
                if not start <= when < end:
                    continue
                state["certs"] += 1
                state["names"] += len(names)
                for raw in names:
                    name = clean(raw)
                    if name and worth_keeping(name):
                        state["kept"][name] = min(when, state["kept"].get(name, when))
            state["next"] += 1
            if (state["next"] - state["first"]) % every == 0:
                save()
    finally:
        save()


def worth_keeping(name):
    """Names that match a brand, and any near miss on a hosting platform.

    Scoring happens later, so a day can be scored again without reading it again.
    """
    return worth_a_look(name) and (match(name) is not None or split(name)[3])
