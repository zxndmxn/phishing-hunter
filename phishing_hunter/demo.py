"""A short run on made-up names and recorded answers. Nothing touches the network.

The names go through the same rules, scoring, grouping and report as a real day.
"""

import json
from datetime import datetime

from . import report
from .names import DATA, clean, defang
from .rules import match
from .score import ALERT, assess


class Look:
    """Stands in for Lookups. A name without a recorded answer is an error, never a lookup."""

    def __init__(self, records):
        self.records = records

    def registry(self, domain):
        return {"exists": True, "created": self.records[domain]["created"], "status": []}

    def dns(self, name, kind):
        found = self.records[name][kind]
        return ("ok" if found else "empty"), found

    def answers_everything(self, ending):
        return False


class Answers:
    """Agent answers written for the demo, found by the name they are about."""

    def __init__(self, answers):
        self.answers = {defang(host): json.dumps(a) for host, a in answers.items()}

    def ask(self, req):
        return self.answers.get(json.loads(req["messages"][0]["content"])["host"])


def run():
    data = json.loads((DATA / "demo.json").read_text("utf-8"))
    seen = int(datetime.fromisoformat(data["seen"]).timestamp() * 1000)
    look, scored, ignored = Look(data["records"]), [], []
    for name in map(clean, data["names"]):
        found = match(name)
        if found:
            scored.append(assess(found, seen, look))
        else:
            ignored.append(name)
    lines = [f"DEMO: {len(data['names'])} made-up names, recorded lookups, agent answers written in advance. "
             "No network.", "", report.many(scored, client=Answers(data["answers"])), "",
             f"Noticed, but under the {ALERT} points an alert needs:"]
    lines += [f"  {defang(r['host'])}   {r['score']}/100   {r['facts'][0]['text']}" for r in scored if not r["alert"]]
    lines += ["", "Ignored, because no brand is being copied:"]
    lines += [f"  {defang(name)}" for name in ignored]
    return "\n".join(lines)
