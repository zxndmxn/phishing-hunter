"""Points for a name alone. These rules are frozen: see FROZEN and freeze.py."""

import re
from dataclasses import dataclass
from difflib import get_close_matches

from .brands import BRANDS
from .names import decode, fold, shape, split

IMITATES, WHOLE, TYPO, INSIDE = 45, 25, 25, 20
LURE_WORD = 15
# On a hosting platform the age and mail records belong to the platform, so the part
# the visitor chose has to carry the score alone.
CHOSEN, CHOSEN_LURE, PROJECT, UNRELATED = 15, 25, -25, -15

LURES = ("login logon signin secur verif account support help update confirm unlock billing "
         "payment wallet recover alert service konto refund suspend auth 2fa kyc claim bonus "
         "reward").split()
_LURE = re.compile("|".join(LURES))
_CHOSEN_LURE = re.compile("|".join(LURES + ["password", "passwort", "log-in", "sign-in", "register", "airdrop",
                                             "rembours"])
                          .replace("auth", "(?<!o)auth").replace("secur", "secur(?!i[^tn])"))
# Words that mark a developer's own project, such as google-oauth-relay.
_PROJECT = set("algorithm analytics api automation backend badge bot bridge clone crawler cron demo deletion "
               "dev dummy endpoint example export fetcher frontend generator gist handler import importer "
               "integration mcp meta mock monitor notification notifications notifier oauth oauth2 permission "
               "poc prod proxy ranking reader refurb relay sample sandbox scraper sdk seo staging starter "
               "stock sync template test testing tracker tracking tutorial updater webhook webhooks worker".split())
# On its own beside a brand, one of these can as easily mean "help with" or "updates from".
_WEAK = re.compile("(?<!o)auth|update|service|alert|help|support|register|account|claim|bonus|reward|confirm")
# Many sites let people sign in with these, so "auth" beside them is usually a login button.
_SIGN_IN_WITH = {"google", "github"}
# Words that say nothing about whether a name copies a brand.
_FILLER = set("access app apps assist assistance care cdn center centre chat chrome client cloud code connect "
              "contact customer customers dashboard desk device direct document email extension find form "
              "home http https keychain notexist index info information line link live lost mail main manage member mobile "
              "network number office official online page pages phone platform portal premium prime profile "
              "pros renewal request required review safe sales screen server session setting settings share "
              "site standard start status store sync system team teams tech user users vault view ware "
              "webapp website webmail work workspace".split())
# Names a platform makes up itself: Cloudflare turns someone@gmail.com into
# someone-gmail-com-s-account, and Snowflake ends its hosts in -account.
_MADE_UP = re.compile(r".+-s-account(?:-[0-9a-f]{4,8})?|"
                      r"(?!.*(?:login|signin|secur|verif|support|help)).+-(?:gmail|outlook|hotmail|icloud|yahoo)-"
                      r"(?:com-)?account(?:-[0-9a-f]{4,8})?")
# Delivery networks and translation proxies: the name belongs to whoever owns the real domain.
_RELAYS = ("akadns.net", "akamaiedge.net", "akamaized.net", "cdn.cloudflare.net", "edgekey.net",
           "edgesuite.net", "trafficmanager.net", "translate.goog")
# A person's own storage box or a company's data warehouse, not a page host.
_DEVICES = ("myfritz.net", "myqnapcloud.com", "quickconnect.to", "snowflake.app", "synology.me", "ts.net")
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
    label: str = ""        # the part of the name that carries the brand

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
_RELAY_ENDS = tuple("." + x for x in _RELAYS)
_DEVICE_ENDS = tuple("." + x for x in _DEVICES)
_WHOLE = {b.name for b in BRANDS if b.whole}
OFFICIAL = {d for b in BRANDS for d in b.domains}
# The brand joined to a lure word. Letters before the brand must themselves end in a lure
# or a filler word, so that grappleservice is not apple.
_BEFORE = "|".join(["^", r"[\d-]", "my", "the", "web", "www", "secure", "ua", "us", "uk", "en", "pl", "br", *LURES, *sorted(_FILLER)])
_NEAR = {b.name: re.compile(f"(?:{'|'.join(LURES)}){b.name}|(?:{_BEFORE}){b.name}(?:{'|'.join(LURES)})")
         for b in BRANDS}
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


def _letters(text):
    """Fold only the swaps that use letters alone: i for l, rn for m, vv for w."""
    return text.replace("i", "l").replace("rn", "m").replace("vv", "w")


_LURE_ENDS = re.compile("(?:" + "|".join(map(_letters, LURES)) + ")$")
_LURE_STARTS = re.compile("|".join(map(_letters, LURES)))


def _letters_only(token, name):
    """What stands before and after a look-alike made with letters alone, or None."""
    before, found, after = _letters(token).partition(shape(name))
    return (before, after) if found and token.isascii() else None


def _by_accident(token, name):
    """Is this look-alike more likely an ordinary word, or a word with a number?"""
    if fold(token) == shape(name) and re.fullmatch(r"[a-z]+\d{2,}", token):     # app13 is not apple
        return True
    around = _letters_only(token, name)
    if around is None or len(name) >= 8:        # eight letters do not line up by chance
        return False
    before, after = around                      # rosaliegroup is not allegro
    return bool(before and after and not _LURE_ENDS.search(before) and not _LURE_STARTS.match(after))


def _sign(brand, front, main, tokens, text):
    """The strongest sign that a name imitates one brand: (id, points, reason)."""
    name = brand.name
    real = _REAL[name].search(front + "." if front else "") or re.search(
        r"(?:^|\.)(?:" + "|".join(map(re.escape, brand.domains)) + ")-", text)
    if real and "mail.protection.outlook.com" not in text:     # an imported mail record, not a copy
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


def _carrier(sign, labels):
    """The label that carries the brand. A copied domain spans labels, so then it is all of them."""
    if sign[0] == "real-inside":
        return ".".join(labels)
    spelled = sign[2].split('"')[1]
    return next(x for x in labels if spelled in x)


_PIECES = re.compile("(?:" + "|".join([*sorted(_FILLER, key=len, reverse=True), "orization", "entication",
                                       "ation", "ement", "log", "pro", "my", "en", "us", "er", "or", "s", "r"]) + ")+")


def _unrelated(label, name, sign):
    """The first longer word beside the brand that is not a lure, a filler or the brand again."""
    spelled = sign[2].split('"')[1]
    label = re.sub(r"-[a-z]+-[0-9a-f]{6}$", "", label)         # Netlify adds a random word and code
    for word in re.split(r"[.-]", label):
        rest = _CHOSEN_LURE.sub("", word.replace(spelled, "").replace(name, ""))
        if (len(rest) >= 6 and rest.isalpha() and rest not in TYPOS and not _PIECES.fullmatch(rest)
                and not get_close_matches(rest, _FILLER, 1, 0.8)):
            return word
    return None


def _chosen(name, sign, label, ending):
    """Further reasons from the label that a customer chose on a hosting platform."""
    out, real = [], sign[0] == "real-inside"
    # A tunnel often carries a real host name and nothing else, and "lcloud" can be
    # someone's own name, so neither counts as chosen to deceive without a lure word.
    plain = (sign[0] == "lookalike" and name in _WHOLE
             and _letters_only(sign[2].split('"')[1], name) is not None)
    if not real and not plain and not ("." + ending).endswith(_DEVICE_ENDS):
        out.append(("chosen", CHOSEN, f"the visitor chose this name on {ending}"))
    lures = [m[0] for m in _CHOSEN_LURE.finditer(label.replace(name, " "))]
    if lures:
        out.append(("lure", CHOSEN_LURE, f'lure word next to it: "{lures[0]}"'))
    project = sorted(_PROJECT & set(re.split(r"[.-]", label)))
    if project:
        out.append(("project", PROJECT, f'reads like a developer\'s project: "{project[0]}"'))
    elif set(lures) == {"auth"} and name in _SIGN_IN_WITH:
        out.append(("project", PROJECT, f'"auth" beside {name} is usually a login button'))
    elif len(set(lures)) == 1 and not real and sign[0] != "lookalike" and _WEAK.fullmatch(lures[0]):
        word = _unrelated(label, name, sign)
        if word:
            out.append(("unrelated", UNRELATED, f'"{word}" has nothing to do with {name}'))
    return out


def match(host):
    """The best brand match for a cleaned host name, or None."""
    front, domain, ending, hosted = split(host)
    if domain is None or domain in OFFICIAL or hosted and ("." + ending).endswith(_RELAY_ENDS):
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
    label = _carrier(sign, labels)
    if hosted:
        return Match(host, domain, ending, True, name, (sign, *_chosen(name, sign, label, ending)), label)
    reasons = [sign]
    lure = _LURE.search((".".join(labels) + "." + ending).replace(name, " "))
    if lure:
        reasons.append(("lure", LURE_WORD, f'lure word: "{lure[0]}"'))
    return Match(host, domain, ending, False, name, tuple(reasons), label)
