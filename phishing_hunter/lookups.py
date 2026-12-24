"""Public records about a name: the registry (RDAP) and DNS.

Nothing here connects to the name itself. DNS questions go to this computer's own
resolver, which asks on our behalf.
"""

import http.client
import json
import secrets
from datetime import datetime, timezone
from functools import cached_property
from urllib.parse import urlsplit

import dns.exception
import dns.resolver

from . import __version__
from .names import DATA
from .pace import Breaker, Pace

PER_MINUTE = 60          # registry and DNS lookups together
MAX_ANSWER = 1024 * 1024


class Lookups:
    def __init__(self, pace=None, breaker=None, resolver=None):
        self.pace = pace or Pace(PER_MINUTE)
        self.breaker = breaker or Breaker()
        if resolver is None:
            resolver = dns.resolver.Resolver()
            resolver.lifetime = 6
        self.resolver = resolver
        self.set_aside = {}      # registry server -> why we stopped asking it
        self.wildcards = {}

    @cached_property
    def servers(self):
        """Ending -> registry address, from IANA's published list."""
        out = {}
        for endings, urls in json.loads((DATA / "rdap.json").read_text())["services"]:
            for url in urls:
                if url.startswith("https://"):
                    out.update(dict.fromkeys(endings, url))
        return out

    def registry(self, domain):
        """{"exists": True/False/None, "created": iso or None, "status": [...], "why": ...}"""
        blank = {"exists": None, "created": None, "status": []}
        url = self.servers.get(domain.rsplit(".", 1)[-1])
        if url is None:
            return blank | {"why": "this ending has no public registry lookup"}
        if url in self.set_aside:
            return blank | {"why": self.set_aside[url]}
        parts = urlsplit(url)
        self.pace.wait()
        conn = http.client.HTTPSConnection(parts.netloc, timeout=15)
        try:
            conn.request("GET", f"{parts.path.rstrip('/')}/domain/{domain}", headers={
                "User-Agent": f"phishing-hunter/{__version__}", "Accept": "application/rdap+json"})
            answer = conn.getresponse()
            body = answer.read(MAX_ANSWER)
        except (OSError, http.client.HTTPException) as error:
            self.set_aside[url] = f"the registry could not be reached ({type(error).__name__})"
            self.breaker.fail(f"{parts.netloc}: {error}")
            return blank | {"why": self.set_aside[url]}
        finally:
            conn.close()
        self.breaker.ok()
        if answer.status == 404:
            return blank | {"exists": False}
        if answer.status != 200:
            if answer.status == 429 or answer.status >= 500:
                self.set_aside[url] = f"the registry stopped answering (HTTP {answer.status})"
            return blank | {"why": f"the registry answered HTTP {answer.status}"}
        try:
            data = json.loads(body)
            created = next((e["eventDate"] for e in data.get("events", [])
                            if e.get("eventAction") == "registration"), None)
            if created:
                created = datetime.fromisoformat(created.replace("Z", "+00:00"))
                if created.tzinfo is None:
                    created = created.replace(tzinfo=timezone.utc)
                created = created.isoformat()
            status = [s for s in data.get("status", []) if isinstance(s, str)]
        except (ValueError, KeyError, TypeError, AttributeError):
            return blank | {"why": "the registry's answer could not be read"}
        return {"exists": True, "created": created, "status": status}

    def dns(self, name, kind):
        """(state, answers). state: ok, empty, missing, blocked or unknown."""
        self.pace.wait()
        try:
            answer = self.resolver.resolve(name + ".", kind, search=False)
            found = [r.to_text().lower() for r in answer]
        except dns.resolver.NXDOMAIN:
            self.breaker.ok()
            return "missing", []
        except dns.resolver.NoAnswer:
            self.breaker.ok()
            return "empty", []
        except dns.resolver.NoNameservers:      # the resolver answered, with an error
            self.breaker.ok()
            return "unknown", []
        except (dns.exception.DNSException, OSError) as error:
            self.breaker.fail(f"DNS: {type(error).__name__}")
            return "unknown", []
        self.breaker.ok()
        if kind == "A" and found and all(a == "0.0.0.0" for a in found):
            return "blocked", []
        return "ok", found

    def answers_everything(self, ending):
        """True if even a made-up name exists under this ending, as with .ph."""
        if ending not in self.wildcards:
            state, _ = self.dns(f"no-such-name-{secrets.token_hex(6)}.{ending}", "A")
            self.wildcards[ending] = state == "ok"
        return self.wildcards[ending]
