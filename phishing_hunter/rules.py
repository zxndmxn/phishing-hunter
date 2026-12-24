"""Points for a name alone. These rules are frozen: see FROZEN and freeze.py."""

import re
from dataclasses import dataclass

from .brands import BRANDS
from .names import decode, fold, shape, split

IMITATES, WHOLE, TYPO, INSIDE = 45, 25, 25, 20
LURE_WORD, FREE_HOSTING = 15, 5

LURES = ("login logon signin secur verif account support help update confirm unlock billing "
         "payment wallet recover alert service konto refund suspend auth 2fa kyc claim bonus "
         "reward").split()
_LURE = re.compile("|".join(LURES))
# Real words one letter away from a brand.
_NOT_TYPOS = {"finance", "allegra", "allegri", "payal"}
_LETTERS = "abcdefghijklmnopqrstuvwxyz0123456789-"


@dataclass(frozen=True)
class Match:
    host: str
    domain: str            # what one owner controls
    ending: str
    hosted: bool           # a customer name on a hosting platform
    brand: str
    reasons: tuple         # ((id, points, text), ...)

    @property
    def points(self):
        return sum(p for _, p, _ in self.reasons)


def _edits(word):
    """Every string one insert, delete, replace or swap away from word."""
    cuts = [(word[:i], word[i:]) for i in range(len(word) + 1)]
    out = {a + b[1:] for a, b in cuts if b}
    out |= {a + b[1] + b[0] + b[2:] for a, b in cuts if len(b) > 1}
    out |= {a + c + b[1:] for a, b in cuts if b for c in _LETTERS}
    out |= {a + c + b for a, b in cuts for c in _LETTERS}
    return out - {word}


TYPOS = {}
for _b in BRANDS:
    if (len(_b.name) >= 7 or _b.name == "paypal") and not _b.whole:
        for _t in _edits(_b.name):
            if _t not in _NOT_TYPOS:
                TYPOS.setdefault(_t, _b.name)
OFFICIAL = {d for b in BRANDS for d in b.domains}
_NEAR = {b.name: re.compile(f"(?:{'|'.join(LURES)}){b.name}|{b.name}(?:{'|'.join(LURES)})") for b in BRANDS}
_REAL = {b.name: re.compile(r"(?:^|[.-])(?:" + "|".join(map(re.escape, b.domains)) + r")(?=[.-])")
         for b in BRANDS}

# Fast first pass. It may let harmless names through but must not drop a match.
_ANY = re.compile("|".join(sorted({re.escape(shape(b.name)) for b in BRANDS}
                                  | {re.escape(shape(d)) for b in BRANDS for d in b.domains if b.name not in d})))
_SPLIT = re.compile(r"[.\n-]")


def worth_a_look(name):
    text = shape(name)
    return ("xn--" in name or _ANY.search(text) is not None
            or any(t in TYPOS for t in (*name.split("."), *_SPLIT.split(name))))


def _sign(brand, front, main, tokens, text):
    """The strongest sign that a name imitates one brand: (id, points, reason)."""
    name = brand.name
    real = _REAL[name].search(front + "." if front else "") or re.search(
        r"(?:^|\.)(?:" + "|".join(map(re.escape, brand.domains)) + ")-", text)
    if real:
        return "real-inside", IMITATES, f"a real {name} domain is written inside the name"
    want = shape(name)
    for t in tokens:
        if len(name) >= 5 and t != name and fold(t) == want:
            return "lookalike", IMITATES, f'"{t}" uses look-alike characters for {name}'
    for t in tokens:
        if len(name) >= 6 and not brand.whole and name not in t and want in fold(t):
            return "lookalike", IMITATES, f'"{t}" holds a look-alike spelling of {name}'
    if name in tokens:
        return "whole-word", WHOLE, f'"{name}" stands as a word of its own'
    for t in tokens:
        if TYPOS.get(t) == name:
            return "typo", TYPO, f'"{t}" is one typo away from {name}'
    if brand.whole:
        if any(_NEAR[name].search(t) for t in tokens):
            return "inside", INSIDE, f'"{name}" is joined to a lure word'
    elif name in main or name in front:
        return "inside", INSIDE, f'"{name}" is inside a longer word'
    return None


def match(host):
    """The best brand match for a cleaned host name, or None."""
    front, domain, ending, hosted = split(host)
    if domain is None or domain in OFFICIAL:
        return None
    # A platform's own suffix can be a brand's domain, as with github.io.
    labels = [decode(x) for x in (*front, domain[:-len(ending) - 1])]
    front_text, main = ".".join(labels[:-1]), labels[-1]
    tokens = list(dict.fromkeys(t for x in labels for t in (x, *x.split("-")) if t))
    text = ".".join(labels) + "." + ending
    best = None
    for brand in BRANDS:
        sign = _sign(brand, front_text, main, tokens, text)
        if sign and (best is None or sign[1] > best[1][1]):
            best = brand.name, sign
    if best is None:
        return None
    name, sign = best
    reasons = [sign]
    lure = _LURE.search((".".join(labels) + ("" if hosted else "." + ending)).replace(name, " "))
    if lure:
        reasons.append(("lure", LURE_WORD, f'lure word: "{lure[0]}"'))
    if hosted:
        reasons.append(("free-hosting", FREE_HOSTING, f"a customer name on {ending}"))
    return Match(host, domain, ending, hosted, name, tuple(reasons))
