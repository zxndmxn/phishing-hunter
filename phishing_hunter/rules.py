"""Points for a name alone. These rules are frozen: see FROZEN and freeze.py."""

import re
from dataclasses import dataclass

from .brands import BRANDS
from .names import decode, fold, shape, split

IMITATES, WHOLE, TYPO, INSIDE = 45, 25, 25, 20
LURE_WORD = 15
# On a hosting platform the age and mail records belong to the platform, so the part
# the visitor chose has to carry the score alone.
CHOSEN, CHOSEN_LURE, PROJECT = 15, 25, -25

LURES = ("login logon signin secur verif account support help update confirm unlock billing "
         "payment wallet recover alert service konto refund suspend auth 2fa kyc claim bonus "
         "reward").split()
_LURE = re.compile("|".join(LURES))
_CHOSEN_LURE = re.compile("|".join(LURES + ["password", "passwort", "log-in", "sign-in", "register", "airdrop"])
                          .replace("auth", "(?<!o)auth"))
# Words that mark a developer's own project, such as google-oauth-relay.
_PROJECT = set("api badge bot clone demo dev dummy example mcp oauth oauth2 proxy relay sdk template "
               "test tutorial webhook worker".split())
# Names a platform makes up itself: Cloudflare turns someone@gmail.com into
# someone-gmail-com-s-account, and Snowflake ends its hosts in -account.
_MADE_UP = re.compile(r".+-s-account|.+-(?:az|aws|gcp)-.+-account")
# Real words and companies one letter away from a brand.
_NOT_TYPOS = {"finance", "allegra", "allegri", "payal", "paypay"}
# Ordinary words that hold a brand, or a look-alike of one, by accident.
_HARMLESS = re.compile("egroup|servicebay")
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
_WHOLE = {b.name for b in BRANDS if b.whole}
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


def _letters_only(token, name):
    """Where a look-alike made with letters alone (i for l, rn for m) starts and ends, or None."""
    text = token.replace("i", "l").replace("rn", "m").replace("vv", "w")
    at = text.find(shape(name)) if text.isascii() else -1
    return None if at < 0 else (at == 0, at + len(shape(name)) == len(text))


def _by_accident(token, name):
    """Is this look-alike more likely an ordinary word, or a word with a number?"""
    if fold(token) == shape(name) and re.fullmatch(r"[a-z]+\d{2,}", token):     # app13 is not apple
        return True
    edges = _letters_only(token, name)
    return edges is not None and not any(edges)              # rosaliegroup is not allegro


def _sign(brand, front, main, tokens, text):
    """The strongest sign that a name imitates one brand: (id, points, reason)."""
    name = brand.name
    real = _REAL[name].search(front + "." if front else "") or re.search(
        r"(?:^|\.)(?:" + "|".join(map(re.escape, brand.domains)) + ")-", text)
    if real:
        return "real-inside", IMITATES, f"a real {name} domain is written inside the name"
    want = shape(name)
    for t in tokens:
        if len(name) >= 5 and t != name and fold(t) == want and not _by_accident(t, name):
            return "lookalike", IMITATES, f'"{t}" uses look-alike characters for {name}'
    for t in tokens:
        if len(name) >= 6 and not brand.whole and name not in t and want in fold(t) and not _by_accident(t, name):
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


def _chosen(name, sign, labels, ending):
    """Further reasons from the labels that a customer chose on a hosting platform."""
    if sign[0] == "real-inside":            # the copied domain spans labels, so look at all of them
        label = ".".join(labels)
    else:
        spelled = sign[2].split('"')[1]     # the text that gave the sign away
        label = next(x for x in labels if spelled in x)
    out = []
    # A tunnel often carries a real host name and nothing else, and "lcloud" can be
    # someone's own name, so neither counts as chosen to deceive without a lure word.
    plain = sign[0] == "lookalike" and name in _WHOLE and _letters_only(spelled, name) is not None
    if sign[0] != "real-inside" and not plain:
        out.append(("chosen", CHOSEN, f"the visitor chose this name on {ending}"))
    lure = _CHOSEN_LURE.search(label.replace(name, " "))
    if lure:
        out.append(("lure", CHOSEN_LURE, f'lure word next to it: "{lure[0]}"'))
    project = sorted(_PROJECT & set(re.split(r"[.-]", label)))
    if project:
        out.append(("project", PROJECT, f'reads like a developer\'s project: "{project[0]}"'))
    return out


def match(host):
    """The best brand match for a cleaned host name, or None."""
    front, domain, ending, hosted = split(host)
    if domain is None or domain in OFFICIAL:
        return None
    # A platform's own suffix can be a brand's domain, as with github.io.
    labels = [decode(x) for x in (*front, domain[:-len(ending) - 1])]
    labels = [_HARMLESS.sub("-", x) for x in labels]
    if hosted:
        labels = [x for x in labels if not _MADE_UP.fullmatch(x)]
        if not labels:
            return None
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
    if hosted:
        return Match(host, domain, ending, True, name, tuple([sign] + _chosen(name, sign, labels, ending)))
    reasons = [sign]
    lure = _LURE.search((".".join(labels) + "." + ending).replace(name, " "))
    if lure:
        reasons.append(("lure", LURE_WORD, f'lure word: "{lure[0]}"'))
    return Match(host, domain, ending, False, name, tuple(reasons))
