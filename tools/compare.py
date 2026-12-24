"""Compare an older version with this one on names neither set of rules was written from.

    python tools/compare.py OLD_VERSION_FOLDER DATA_FOLDER lists|day|count

"lists" scores the labelled lists, "day" the certificate day, "count" only counts.

Both versions see the same names and share the same lookup answers. A name is left out
if it, or its owner's domain, was in a list or a day used while writing the rules.
"""

import csv
import importlib
import importlib.util
import io
import json
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).parent.parent))
from phishing_hunter import cli, evaluate, freeze, names, rules, score  # noqa: E402
from phishing_hunter.lookups import Lookups  # noqa: E402

SINCE = "2026-06-24"             # older reports have mostly lost their registry record


def old_version(folder):
    """The older rules and score modules, loaded under another name."""
    spec = importlib.util.spec_from_file_location(
        "old_hunter", folder / "phishing_hunter/__init__.py",
        submodule_search_locations=[str(folder / "phishing_hunter")])
    sys.modules["old_hunter"] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sys.modules["old_hunter"])
    return importlib.import_module("old_hunter.rules"), importlib.import_module("old_hunter.score")


class Shared:
    """Lookups that remember every answer, so both versions score the same facts."""

    def __init__(self):
        self.look, self.known = Lookups(), {}

    def _once(self, kind, *args):
        key = (kind, *args)
        if key not in self.known:
            self.known[key] = getattr(self.look, kind)(*args)
        return self.known[key]

    def registry(self, domain):
        return self._once("registry", domain)

    def dns(self, name, kind):
        return self._once("dns", name, kind)

    def answers_everything(self, ending):
        return self._once("answers_everything", ending)


def _host(value):
    value = value.replace("[.]", ".")
    try:
        host = urlsplit(value).hostname if "://" in value else value.split("/")[0]
    except ValueError:
        return None
    name = names.clean(host or "")
    return name and name.removeprefix("www.")


def used(lists, day):
    """Every name, and every owner's domain, that the rules may have been written from."""
    seen = set()
    for file in ("phishunt.json", "tweetfeed.json"):
        seen.update(evaluate.load(lists / file))
    for log in ("sycamore", "willow"):
        seen.update(h["host"] for h in json.loads((day / f"{log}.json").read_text())["hits"].values())
    return seen | {d for d in (names.split(n)[1] for n in seen) if d}


def _zipped(path):
    with zipfile.ZipFile(path) as z:
        return io.TextIOWrapper(io.BytesIO(z.read(z.namelist()[0])), "utf-8").read().splitlines()


def lists(folder):
    """{list: {name: date listed}} before the names already used are taken out."""
    phish, tank, top, hosted = {}, {}, {}, {}
    for row in csv.reader((folder / "tf-year-url.json").open(encoding="utf-8")):
        if len(row) > 3 and row[2] in ("url", "domain") and row[0] >= SINCE:
            phish.setdefault(_host(row[3]), row[0])
    for row in csv.DictReader((folder / "phishtank.csv").open(encoding="utf-8")):
        if row["submission_time"] >= SINCE:
            tank.setdefault(_host(row["url"]), row["submission_time"])
    for line in _zipped(folder / "tranco.zip"):
        rank, name = line.split(",")
        if int(rank) > 200_000:
            top.setdefault(names.clean(name), "")
    for line in _zipped(folder / "umbrella.zip"):
        name = names.clean(line.split(",")[1])
        if name and names.split(name)[3] and names.split(name)[1]:
            hosted.setdefault(name, "")
    return {"tweetfeed": phish, "phishtank": tank, "tranco 200k-1M": top, "umbrella, hosted names": hosted}


def main():
    old_folder, data, part = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
    assert freeze.intact(), "the rules changed after the freeze"
    old_rules, old_score = old_version(old_folder)
    versions = {"v0.1": (old_rules, old_score), "v0.2": (rules, score)}
    seen = used(data / "lists", data / "2026-12-22")
    found = ({"certificates, 23 December": cli._merged(data / "2026-12-23")} if part == "day"
             else lists(data / "lists"))
    look, now, out = Shared(), int(datetime.now(timezone.utc).timestamp() * 1000), {}
    for title, items in found.items():
        day = title.startswith("certificates")
        items = {n: w for n, w in items.items()
                 if n and n not in seen and names.split(n)[1] not in seen}
        result = {"names": len(items)}
        for version, (r, s) in versions.items():
            best, hosts = {}, {}
            for n in sorted(items):
                if not r.worth_a_look(n) or (m := r.match(n)) is None:
                    continue
                hosts.setdefault(m.domain, []).append(n)
                if m.domain not in best or m.points > best[m.domain].points:
                    best[m.domain] = m
            if part == "count":
                result[version] = {"noticed": sum(map(len, hosts.values())), "need a lookup": sum(
                    m.points >= (60 if m.hosted else 30) for m in best.values())}
                continue
            records = []
            for domain, m in best.items():
                when = min(items[n] for n in hosts[domain]) if day else evaluate._millis(items[m.host], now)
                records.append(s.assess(m, when, look))
            result[version] = {"noticed": sum(map(len, hosts.values())), "records": records,
                               "caught names": sorted(n for x in records if x["alert"] for n in hosts[x["domain"]])}
        out[title] = result
        print(title, {k: v if isinstance(v, int) else {a: b if isinstance(b, int) else len(b) for a, b in v.items()}
                      for k, v in result.items()}, f"{look.look.pace.count} lookups", flush=True)
        if part != "count":
            cli._write(data / "compare" / f"{part}.json", out)
    print("failed lookups:", look.look.breaker.total, "set aside:", look.look.set_aside)


if __name__ == "__main__":
    main()
