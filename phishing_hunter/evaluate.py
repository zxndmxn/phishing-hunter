"""Count misses and false alarms on labelled names. See docs/MEASURING.md for the lists."""

import csv
import io
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .brands import BRANDS
from .names import clean
from .rules import match

_BRAND = re.compile("|".join(b.name for b in BRANDS if len(b.name) >= 5))


def load(path, after=None):
    """Names from a list. Dated lists keep only entries added after a time."""
    text = Path(path).read_text("utf-8", "replace")
    if text.lstrip().startswith("["):
        rows = json.loads(text)
        raw = [(r.get("DomainAddress") or r.get("value") or r.get("url") or r.get("domain"),
                r.get("InsertDate") or r.get("date") or r.get("first_seen") or "") for r in rows]
    elif text.startswith("phish_id,"):
        raw = [(r["url"], r["submission_time"]) for r in csv.DictReader(io.StringIO(text))]
    else:
        raw = [(line.split(",")[-1], "") for line in text.split()]
    names = {}
    for value, when in raw:
        if not value or after and when[:19].replace(" ", "T") <= after[:19]:
            continue
        try:
            host = urlsplit(value).hostname if "://" in value else value
        except ValueError:
            continue
        name = clean(host or "")
        if name:
            names.setdefault(name.removeprefix("www."), when)
    return names


def _millis(when, default):
    """A list's date as milliseconds; default if there is none."""
    try:
        day = datetime.fromisoformat(when[:19].replace(" ", "T"))
    except ValueError:
        return default
    return int(day.replace(tzinfo=timezone.utc).timestamp() * 1000)


def measure(names, now, assess):
    """Run the whole pipeline over {name: date listed} and count what comes out."""
    found = [m for m in map(match, names) if m]
    best = {}
    for m in found:
        if m.domain not in best or m.points > best[m.domain].points:
            best[m.domain] = m
    records = [assess(m, _millis(names[m.host], now)) for m in best.values()]
    alerts = {r["domain"] for r in records if r["alert"]}
    hit = [m.host for m in found if m.domain in alerts]
    branded = [n for n in names if _BRAND.search(n)]
    return {"names": len(names), "noticed": len(found), "alerted": len(hit),
            "spells a brand": len(branded),
            "spells a brand, alerted": len(set(branded) & set(hit)),
            "presence": dict(Counter(r["presence"] for r in records if r["score"] >= 50)),
            "records": records}
