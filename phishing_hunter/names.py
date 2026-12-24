"""Host names: splitting, lookalike folding, and safe printing."""

import re
import unicodedata
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).parent / "data"

# Platforms that give each customer a name but are not on the Public Suffix List.
PLATFORMS = """
000webhostapp.com byethost.com canva.site ghost.io glitch.me godaddysites.com great-site.net
hostingersite.com hs-sites.com hubspotpagebuilder.com infinityfreeapp.com jimdosite.com
lovestoblog.com my.canva.site mybluehost.me mystrikingly.com nip.io page.link rf.gd site123.me
strikingly.com temporary.site tumblr.com ukit.me webador.com webwave.dev weebly.com
weeblysite.com wordpress.com wpcomstaging.com zapier.app
""".split()

# Cyrillic and Greek letters drawn like Latin ones, from phishing-detector.
_LOOKALIKE = str.maketrans("аеорсухіјѕԁԛԝһӏɡαοερνιɑ", "aeopcyxijsdqwhlgaoepvia")
# One shape per group: i, l and 1 are easy to confuse, as are 0 and o, 3 and e, 5 and s.
_SHAPE = str.maketrans("i1035", "lloes")


def shape(text):
    """ASCII text with look-alike characters folded into one form."""
    return text.translate(_SHAPE).replace("rn", "m").replace("vv", "w")


def fold(text):
    """Like shape(), for text that may hold accents or other alphabets."""
    if not text.isascii():
        text = unicodedata.normalize("NFKD", text.casefold())
        text = "".join(c for c in text if not unicodedata.combining(c)).translate(_LOOKALIKE)
    return shape(text)


def decode(label):
    """A punycode label as people see it; unchanged if it does not decode."""
    if label.startswith("xn--"):
        try:
            return label[4:].encode("ascii").decode("punycode")
        except (UnicodeError, IndexError, OverflowError):
            pass
    return label


def defang(name):
    """A name that cannot be clicked, with control characters removed."""
    name = "".join(c if c.isprintable() else "?" for c in name)
    return name.replace(".", "[.]")


_VALID = re.compile(r"(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]*[a-z0-9]")


def clean(name):
    """A certificate name in lower case without its wildcard, or None."""
    name = name.lower().removeprefix("*.").rstrip(".")
    return name if _VALID.fullmatch(name) else None


@lru_cache(1)
def _suffixes():
    rules, private = {}, False
    for line in (DATA / "public_suffix_list.dat").read_text("utf-8").splitlines():
        if "BEGIN PRIVATE DOMAINS" in line:
            private = True
        line = line.strip()
        if line and not line.startswith("//"):
            key = ".".join(p if p.isascii() else "xn--" + p.encode("punycode").decode()
                           for p in line.split("."))
            rules[key] = private
    return rules | dict.fromkeys(PLATFORMS, True)


def split(host):
    """Return (labels in front, registrable domain, its ending, hosted).

    hosted is True when the ending belongs to a platform that hands out names to
    its customers, such as pages.dev. The registrable part is None for a bare ending.
    """
    rules, labels = _suffixes(), host.split(".")
    size, hosted = 1, False
    for i in range(len(labels)):
        tail = ".".join(labels[i:])
        if "!" + tail in rules:
            size, hosted = len(labels) - i - 1, rules["!" + tail]
            break
        if tail in rules:
            size, hosted = len(labels) - i, rules[tail]
            break
        if i + 1 < len(labels) and "*." + ".".join(labels[i + 1:]) in rules:
            size, hosted = len(labels) - i, rules["*." + ".".join(labels[i + 1:])]
            break
    ending = ".".join(labels[-size:])
    if len(labels) <= size:
        return [], None, ending, hosted
    return labels[:-size - 1], ".".join(labels[-size - 1:]), ending, hosted
