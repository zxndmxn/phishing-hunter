"""Add public records to a name match and give the total."""

from datetime import datetime, timezone

from .brands import BRANDS, NAME_SERVERS

ALERT = 60
NEW_WEEK, NEW_MONTH, MAIL, LONG_HELD = 20, 10, 10, -15
YEARS = 5 * 365
_OWN = {b.name: tuple("." + d for d in (*b.domains, *NAME_SERVERS.get(b.name, ()))) for b in BRANDS}


def _age(created, seen):
    """Days between registration and the certificate, never below zero."""
    seen = datetime.fromtimestamp(seen / 1000, timezone.utc)
    return max((seen - datetime.fromisoformat(created)).days, 0)


def assess(match, seen, look):
    """Look up what can still change the outcome, and return a record."""
    facts = [{"id": i, "points": p, "text": t} for i, p, t in match.reasons]
    unknown = []
    out = {"host": match.host, "domain": match.domain, "brand": match.brand, "seen": seen,
           "label": match.label, "presence": "not checked", "owned": False}

    def add(id, points, text):
        facts.append({"id": id, "points": points, "text": text})

    def total():
        return sum(f["points"] for f in facts)

    def finish():
        out.update(facts=facts, unknown=unknown, score=0 if out["owned"] else total())
        out["alert"] = out["score"] >= ALERT
        return out

    if match.hosted:
        unknown.append(f"age and mail: {match.ending} belongs to the platform, not the customer")
        if total() >= ALERT:
            state, _ = look.dns(match.host, "A")
            out["presence"] = {"ok": "resolves", "missing": "does not resolve, or blocked",
                               "blocked": "possibly blocked"}.get(state, "unknown")
        return finish()

    if total() + NEW_WEEK + MAIL < ALERT:
        return finish()
    reg = look.registry(match.domain)
    if reg["created"]:
        days = _age(reg["created"], seen)
        points = NEW_WEEK if days <= 7 else NEW_MONTH if days <= 30 else 0
        if days > YEARS and match.reasons[0][0] == "lookalike":
            points = LONG_HELD          # a short name that only looks like the brand, held for years
        add("age", points, f"registered {reg['created'][:10]}, {days} days before this certificate")
    else:
        unknown.append("registration date: " + reg.get("why", "the registry gives none"))
    if total() + MAIL < ALERT:
        return finish()

    servers_state, servers = look.dns(match.domain, "NS")
    servers = [s.rstrip(".") for s in servers]
    if servers and all(("." + s).endswith(_OWN[match.brand]) for s in servers):
        out["owned"] = True
        add("owned", 0, f"every name server belongs to {match.brand}")
        out["presence"] = "resolves"
        return finish()
    if look.answers_everything(match.ending):
        out["presence"] = "unknown"
        unknown.append(f"DNS: every name under .{match.ending} resolves, so it proves nothing")
        return finish()
    address_state, _ = look.dns(match.domain, "A")
    if "blocked" in (servers_state, address_state):
        out["presence"] = "possibly blocked"
    elif "missing" in (servers_state, address_state):
        held = any("hold" in s.lower() for s in reg["status"])
        if reg["exists"] and held:
            out["presence"] = "suspended by the registry or registrar"
        elif reg["exists"]:
            out["presence"] = "possibly blocked"
        elif reg["exists"] is False:
            out["presence"] = "not registered"
        else:
            out["presence"] = "does not resolve; the registry could not say if it exists"
    elif servers_state == address_state == "unknown":
        out["presence"] = "unknown"
    else:
        out["presence"] = "resolves"
    if out["presence"] == "resolves":
        _, mail = look.dns(match.domain, "MX")
        if any(m.split()[-1] != "." for m in mail):
            add("mail", MAIL, "accepts mail")
    else:
        unknown.append(f"mail: {out['presence']}")
    return finish()
