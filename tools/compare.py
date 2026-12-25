"""Compare an older version with this one on names neither set of rules was written from.

    python tools/compare.py OLD_VERSION_FOLDER DATA_FOLDER lists|day|count

"lists" scores the labelled lists, "day" the certificate day, "count" only counts.

Both versions see the same names and share the same lookup answers. A name is left out
if it, or its owner's domain, was in a list or a day used while writing the rules.

Set before the v0.3 test was opened:
- The goal is false alarms under 10% of alerts on an unseen day, counted by alert after
  grouping and also by name, and no fewer likely copies (by name) than v0.2 finds.
- Labels are given to one shuffled list without showing which version raised the name.
  likely:  the name poses as the brand's own page or service.
  false:   it plainly has another purpose, or belongs to the brand.
  unclear: the name alone does not settle it. A group takes its strongest name's label.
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
from phishing_hunter import campaigns, cli, evaluate, freeze, names, rules, score  # noqa: E402
from phishing_hunter.lookups import Lookups  # noqa: E402

USED_SINCE = "2026-06-24"        # reports from here on were scored to compare v0.1 with v0.2
FROM = "2026-01-01"              # older reports have mostly lost their registry record
POLISH_FROM = "2026-12-01"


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


def _reports(folder):
    """(name, date, list) for every report in the two phishing lists."""
    for row in csv.reader((folder / "tf-year-url.json").open(encoding="utf-8")):
        if len(row) > 3 and row[2] in ("url", "domain") and (name := _host(row[3])):
            yield name, row[0], "tweetfeed"
    for row in csv.DictReader((folder / "phishtank.csv").open(encoding="utf-8")):
        if name := _host(row["url"]):
            yield name, row["submission_time"], "phishtank"


def used(data):
    """Every name, and every owner's domain, that the rules may have been written from."""
    seen = {name for name, when, _ in _reports(data / "lists") if when >= USED_SINCE}
    for file in ("phishunt.json", "tweetfeed.json", "tranco-100k-200k.csv"):
        seen.update(evaluate.load(data / "lists" / file))
    for log in ("sycamore", "willow"):
        old = json.loads((data / "2026-12-22" / f"{log}.json").read_text())["hits"]
        seen.update(h["host"] for h in old.values())
        seen.update(json.loads((data / "2026-12-23" / f"{log}.json").read_text())["kept"])
    return seen | {d for d in (names.split(n)[1] for n in seen) if d}


def _zipped(path):
    with zipfile.ZipFile(path) as z:
        return io.TextIOWrapper(io.BytesIO(z.read(z.namelist()[0])), "utf-8").read().splitlines()


def lists(folder):
    """{list: {name: date listed}} before the names already used are taken out."""
    out = {"tweetfeed": {}, "phishtank": {}, "cert polska": {}, "majestic million": {}}
    for name, when, title in _reports(folder):
        if FROM <= when < USED_SINCE:
            out[title].setdefault(name, when)
    for row in json.loads((folder / "certpl.json").read_text("utf-8")):
        if row["InsertDate"] >= POLISH_FROM:
            out["cert polska"].setdefault(_host(row["DomainAddress"]), row["InsertDate"])
    popular = {names.clean(line.split(",")[1]) for file in ("tranco.zip", "umbrella.zip")
               for line in _zipped(folder / file)}
    for row in csv.DictReader((folder / "majestic.csv").open(encoding="utf-8")):
        name = names.clean(row["Domain"])
        if name and name not in popular:
            out["majestic million"].setdefault(name, "")
    return out


def main():
    old_folder, data, part = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
    assert freeze.intact(), "the rules changed after the freeze"
    old_rules, old_score = old_version(old_folder)
    versions = {"old": (old_rules, old_score), "new": (rules, score)}
    seen = used(data)
    found = ({"certificates, 24 December": cli._merged(data / "2026-12-24")} if part == "day"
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
            for x in records:           # the older version does not say which label carries the brand
                x.setdefault("label", (m := rules.match(x["host"])) and m.label or x["host"])
            result[version] = {"noticed": sum(map(len, hosts.values())), "records": records,
                               "alerts": [[x["domain"] for x in g] for g in
                                          campaigns.group(sorted((x for x in records if x["alert"]),
                                                                 key=lambda x: (-x["score"], x["host"])))],
                               "caught names": sorted(n for x in records if x["alert"] for n in hosts[x["domain"]])}
        out[title] = result
        print(title, {k: v if isinstance(v, int) else {a: b if isinstance(b, int) else len(b) for a, b in v.items()}
                      for k, v in result.items()}, f"{look.look.pace.count} lookups", flush=True)
        if part != "count":
            cli._write(data / "compare" / f"v0.3-{part}.json", out)
    print("failed lookups:", look.look.breaker.total, "set aside:", look.look.set_aside)


if __name__ == "__main__":
    main()
