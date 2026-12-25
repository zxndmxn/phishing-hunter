"""Show that the rules did not change between writing them and measuring them."""

import hashlib
from pathlib import Path

HERE = Path(__file__).parent
FILES = ("brands.py", "names.py", "rules.py", "score.py", "campaigns.py", "data/public_suffix_list.dat")
MARK = HERE / "data" / "FROZEN"


def fingerprint():
    total = hashlib.sha256()
    for name in FILES:
        total.update(name.encode() + b"\0" + hashlib.sha256((HERE / name).read_bytes()).digest())
    return total.hexdigest()[:16]


def frozen():
    """(fingerprint, time) recorded at the freeze."""
    mark, when = MARK.read_text().split()
    return mark, when


def intact():
    return MARK.exists() and frozen()[0] == fingerprint()
