"""Print alerts. Every suspect name is written with [.] so it cannot be clicked."""

from .agent import explain, numbered
from .campaigns import group
from .names import defang

TOP = 20


def ranked(records):
    """Alerts, strongest first; ties go to the newest registration, then the name."""
    def order(r):
        born = next((f["text"][11:21] for f in r["facts"] if f["id"] == "age"), "")
        return -r["score"], [-ord(c) for c in born] or [0], r["host"]
    return sorted((r for r in records if r["alert"]), key=order)


def one(record, client=None, more=()):
    lines = [f"{defang(record['host'])}   {record['score']}/100   looks like: {record['brand']}"]
    points = [f["points"] for f in record["facts"]]
    for i, (id, text) in enumerate(numbered(record).items()):
        mark = f"{points[i]:+}" if i < len(points) else ""
        lines.append(f"  {mark:>4} {id:<3} {text}")
    if more:
        shown = ", ".join(defang(r["host"]) for r in more[:3])
        lines.append(f"  Same campaign: {len(more)} more, such as {shown}")
    said = explain(record, client)
    if "answer" in said:
        a = said["answer"]
        lines.append(f"  Agent: {a['verdict']}.")
        for label, part in (("", a["why"]), ("Against: ", a["doubt"])):
            lines.append("    " + label + " ".join(f"{s['text']} ({', '.join(s['facts'])})" for s in part))
    else:
        lines.append(f"  Agent: {said['none']}")
    return "\n".join(lines)


def many(records, top=TOP, client=None):
    alerts = ranked(records)
    groups = group(alerts)
    parts = [one(first, client, more) for first, *more in groups[:top]]
    head = (f"{len(groups)} alerts covering {len(alerts)} names, showing {len(parts)}. "
            "No site was visited, so none is proven.\n")
    return head + "\n" + "\n\n".join(parts) if parts else head
