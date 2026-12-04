"""Core types and helpers shared by the curvefix engine and its rules.

Standard library only, Python 3.9+. Rules live in ./rules/*.py and each module
exports RULES, a list of Rule objects. See rules/README.md for how to add one.
"""
from __future__ import annotations

import dataclasses
import re
from typing import Callable, Iterable, List, Optional

# Priority levels, ordered by the December 2026 NSA advisory (PP-26-4956):
#   P0  key exchange with no post-quantum hybrid (harvest-now-decrypt-later)
#   P1  256-bit elliptic-curve signatures or keys you control
#   P2  stopgaps and informational findings
PRIORITIES = ("P0", "P1", "P2")

# Hybrid post-quantum TLS groups as OpenSSL / IANA name them.
TLS_HYBRID_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
TLS_HYBRID_DEFAULT = "X25519MLKEM768"


@dataclasses.dataclass
class Finding:
    rule_id: str
    priority: str
    stack: str
    path: str
    line: int
    match: str
    message: str
    fixable: bool = False
    # Byte span of the value to replace, and its replacement (only when fixable).
    span: Optional[tuple] = None
    replacement: Optional[str] = None
    requires: str = ""
    verify: str = ""
    reference: str = ""
    external: bool = False  # algorithm imposed by a third party: report only
    in_test: bool = False   # path looks like tests, fixtures or examples

    def to_dict(self) -> dict:
        d = dataclasses.asdict(self)
        d.pop("span", None)
        return d


@dataclasses.dataclass
class Rule:
    id: str
    stack: str
    description: str
    # Decides whether a file is worth reading at all (path test, cheap).
    applies_to: Callable[[str], bool]
    # Returns findings for one file's text.
    scan: Callable[[str, str], Iterable[Finding]]


def line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def strip_comment_prefix(line: str, markers=("#",)) -> bool:
    s = line.lstrip()
    return any(s.startswith(m) for m in markers)


# ---------------------------------------------------------------------------
# OpenSSL group-list handling (nginx, Apache, HAProxy, Node and anything else
# that hands a string to SSL_CTX_set1_groups_list / SSL_CTX_set1_curves_list).
#
# Syntax (OpenSSL 3.5 doc/man3/SSL_CTX_set1_curves.pod): groups are separated
# by ':' inside a tuple and tuples by '/'. A name may carry the prefixes '*'
# (client key share), '?' (ignore if unknown) and '-' (remove). On a TLS 1.3
# server, OpenSSL walks the tuples in order; within a tuple it accepts any
# group the client already sent a key share for, and only asks for a retry
# (HelloRetryRequest) when no share in the current tuple matched. So a hybrid
# sitting in the same tuple as X25519 is skipped for any client that predicted
# only an X25519 share. The hybrid therefore needs a tuple of its own.
# ---------------------------------------------------------------------------

_PREFIX_RE = re.compile(r"^[*?\-]+")


def _bare(name: str) -> str:
    return _PREFIX_RE.sub("", name.strip())


def parse_groups(value: str) -> List[List[str]]:
    """'a:b/c' -> [['a','b'],['c']] keeping prefixes on each token."""
    return [[t for t in tup.split(":") if t != ""] for tup in value.split("/")]


def render_groups(tuples: List[List[str]]) -> str:
    return "/".join(":".join(t) for t in tuples if t)


def is_hybrid(name: str) -> bool:
    b = _bare(name).lower()
    return any(b == h.lower() for h in TLS_HYBRID_GROUPS) or "mlkem" in b


def group_names(value: str) -> List[str]:
    return [_bare(t).lower() for tup in parse_groups(value) for t in tup]


def classify_group_list(value: str) -> str:
    """Return one of: 'default', 'ok', 'flat', 'classical', 'removed'.

    default    'auto' or a bare DEFAULT: the TLS library's own list applies
    ok         a hybrid group is alone in the first tuple
    flat       a hybrid is present but shares a tuple with classical groups,
               or sits behind a classical tuple
    removed    the list explicitly removes the hybrid ('-X25519MLKEM768')
    classical  no hybrid group at all
    """
    v = value.strip()
    if v.lower() == "auto" or v.upper() == "DEFAULT":
        return "default"
    tuples = parse_groups(v)
    tokens = [t for tup in tuples for t in tup]
    if any(t.lstrip("*?").startswith("-") and is_hybrid(t) for t in tokens):
        return "removed"
    if any(_bare(t).upper() == "DEFAULT" for t in tokens):
        # DEFAULT plus edits: the library default (which includes the hybrid
        # on OpenSSL 3.5+) still applies; leave it to a human.
        return "default"
    if not any(is_hybrid(t) for t in tokens):
        return "classical"
    first = tuples[0]
    if first and all(is_hybrid(t) for t in first):
        return "ok"
    return "flat"


# How fix_group_list orders a list it rewrites. The engine sets this from the
# command line ('fix --strongest').
#   default    all three hybrids in one first tuple, then the original list
#              unchanged. Clients that cannot do post-quantum negotiate exactly
#              what they did before, with no extra round trip.
#   strongest  one tuple per security strength, strongest first. A client
#              that supports a stronger group than the one it predicted gets a
#              HelloRetryRequest (one extra round trip) and the stronger group,
#              so classical clients may change group too.
FIX_MODE = "default"

# (major, minor) of the OpenSSH the config runs on, from 'fix --openssh'.
# None means unknown: SSH lists are then reported but never changed.
OPENSSH_VERSION = None

# Security strength in bits used by 'strongest'. Sources:
#   ML-KEM-1024 category 5, ML-KEM-768 category 3: FIPS 203 section 8
#     (hybrids are ranked by their ML-KEM category, then by classical part).
#   NIST curves and brainpool by field size, finite-field groups by modulus:
#     SP 800-57 Part 1 Rev 5, Table 2 (ECC f=256-383: 128, 384-511: 192,
#     512+: 256; FFC L=2048: 112, 3072: 128, 7680: 192, 15360: 256; a size
#     between two rows takes the lower row).
#   X25519 ~128 and X448 ~224: RFC 7748 section 1.
# A group not listed here keeps its original order in a final tuple.
_HYBRID_RANK = {"secp384r1mlkem1024": (5, 192), "x25519mlkem768": (3, 128), "secp256r1mlkem768": (3, 128)}
_CLASSICAL_BITS = {
    "secp521r1": 256, "p-521": 256, "brainpoolp512r1": 256, "brainpoolp512r1tls13": 256,
    "x448": 224,
    "secp384r1": 192, "p-384": 192, "brainpoolp384r1": 192, "brainpoolp384r1tls13": 192,
    "x25519": 128, "prime256v1": 128, "secp256r1": 128, "p-256": 128,
    "brainpoolp256r1": 128, "brainpoolp256r1tls13": 128,
    "ffdhe8192": 192, "ffdhe6144": 128, "ffdhe4096": 128, "ffdhe3072": 128, "ffdhe2048": 112,
}


def _strength_key(token: str):
    b = _bare(token).lower()
    if b in _HYBRID_RANK:
        return (2,) + _HYBRID_RANK[b]
    if is_hybrid(token):
        return (1, 0, 0)          # hybrid we have no rank for: after ranked hybrids
    if b in _CLASSICAL_BITS:
        return (0, _CLASSICAL_BITS[b], 0)
    return (-1, 0, 0)             # unknown: last


def _missing_hybrids(tokens: List[str]) -> List[str]:
    have = {_bare(t).lower() for t in tokens}
    return [h for h in TLS_HYBRID_GROUPS if h.lower() not in have]


def fix_group_list(value: str, mode: Optional[str] = None) -> str:
    """Put post-quantum hybrids in front, in a tuple of their own (see
    FIX_MODE for the two orderings). Never removes a group: every name in the
    input appears in the output. A list that already has a hybrid alone in its
    first tuple is left as it is, except in 'strongest' mode, which re-orders
    it (and adds any missing hybrid) when asked."""
    mode = mode or FIX_MODE
    kind = classify_group_list(value)
    if kind in ("default", "removed") or (kind == "ok" and mode != "strongest"):
        return value
    tuples = parse_groups(value.strip())
    tokens = [t for tup in tuples for t in tup]
    hybrids = [t for t in tokens if is_hybrid(t)] + _missing_hybrids(tokens)
    rest = [[t for t in tup if not is_hybrid(t)] for tup in tuples]
    rest = [t for t in rest if t]
    # A '-' entry removes a group "specified up to that point", so moving
    # entries around could change what it removes: keep the original order.
    removes = any("-" in (_PREFIX_RE.match(t.strip()) or [""])[0] for t in tokens)
    if mode == "strongest" and not removes:
        ordered = hybrids + [t for tup in rest for t in tup]
        new: List[List[str]] = []
        for t in sorted(ordered, key=_strength_key, reverse=True):  # stable: ties keep input order
            if new and _strength_key(new[-1][-1]) == _strength_key(t):
                new[-1].append(t)
            else:
                new.append([t])
    else:
        new = [hybrids] + rest
    out = render_groups(_mark_key_shares(tokens, new))
    assert_no_group_removed(value, out)
    return out


# A client sends key shares for the '*' groups, or, with no '*' anywhere, for
# the leftmost group only; servers ignore '*' and clients ignore '/'
# (SSL_CTX_set1_groups_list(3), OpenSSL 3.5+). Marking the hybrid and the
# group the client used to share makes one list right on both sides, as in
# OpenSSL's own default ("?*X25519MLKEM768 / ?*X25519:..."): a server prefers
# the hybrid tier, a client (HAProxy ssl-default-server-curves, a Node
# tls.connect) offers both shares, so neither a post-quantum nor a classical
# peer needs an extra round trip. OpenSSL allows at most 4 shares.
MAX_KEY_SHARES = 4


def _star(token: str) -> str:
    pre = (_PREFIX_RE.match(token) or [""])[0]
    return token if "*" in pre else pre + "*" + token[len(pre):]


def _mark_key_shares(original: List[str], tuples: List[List[str]]) -> List[List[str]]:
    starred = sum(1 for t in original if "*" in (_PREFIX_RE.match(t) or [""])[0])
    want = set()
    if starred == 0:
        first = next((t for t in original if "-" not in (_PREFIX_RE.match(t) or [""])[0]), None)
        if first is not None:
            want.add(_bare(first).lower())
            starred = 1
    if starred < MAX_KEY_SHARES:
        want.add(TLS_HYBRID_DEFAULT.lower())
    return [[_star(t) if _bare(t).lower() in want else t for t in tup] for tup in tuples]


def assert_no_group_removed(before: str, after: str) -> None:
    """Fail closed: a fix that drops any group is a bug, never a fix."""
    b, a = set(group_names(before)), set(group_names(after))
    missing = b - a
    if missing:
        raise AssertionError(f"fix would remove groups {sorted(missing)}: {before!r} -> {after!r}")


# Paths we never descend into.
SKIP_DIRS = {
    ".git", "node_modules", "vendor", "dist", "build", "target", ".venv", "venv",
    "__pycache__", ".tox", "Pods", "DerivedData", ".build", ".next", ".terraform",
}
# Prose files: findings there are documentation, not configuration.
DOC_SUFFIXES = (".md", ".rst", ".adoc", ".html", ".htm", ".pod", ".txt.md")


TEST_PATH_RE = re.compile(r"(^|/)(tests?|testdata|testflight|spec|fixtures?|examples?|e2e|__tests__)(/|$)|_test\.go$|(^|/)test_[^/]*\.py$|\.(test|spec)\.[jt]sx?$", re.I)


def is_test_path(path: str) -> bool:
    return bool(TEST_PATH_RE.search(path.replace("\\", "/")))


# Set by the engine before scanning, so rules can look at sibling files.
SCAN_ROOT = "."


def nearest_go_version(rel_path: str):
    """(major, minor) from the go line of the nearest go.mod above rel_path, or None."""
    import os
    d = os.path.dirname(os.path.join(SCAN_ROOT, rel_path))
    root = os.path.abspath(SCAN_ROOT)
    while True:
        gm = os.path.join(d, "go.mod")
        if os.path.isfile(gm):
            m = re.search(r"(?m)^go[ \t]+(\d+)\.(\d+)", open(gm, encoding="utf-8", errors="replace").read())
            return (int(m.group(1)), int(m.group(2))) if m else None
        if os.path.abspath(d) == root or os.path.dirname(d) == d:
            return None
        d = os.path.dirname(d)


def is_doc(path: str) -> bool:
    return path.lower().endswith(DOC_SUFFIXES)
