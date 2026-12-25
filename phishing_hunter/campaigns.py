"""Put alerts that repeat one campaign together.

Two alerts belong together when they copy the same brand and the part of the name that
carries it is nearly the same once numbers are taken out.
"""

import re
from difflib import SequenceMatcher

ALIKE = 0.85


def _pattern(record):
    return re.sub(r"\d+", "", record.get("label") or record["host"])


def group(alerts):
    """[[strongest, the rest...], ...] in the order the alerts came."""
    groups = []
    for record in alerts:
        text = _pattern(record)
        for patterns, members in groups:
            if members[0]["brand"] == record["brand"] and any(
                    text == p or SequenceMatcher(None, text, p).ratio() >= ALIKE for p in patterns):
                members.append(record)
                patterns.add(text)
                break
        else:
            groups.append(({text}, [record]))
    return [members for _, members in groups]
