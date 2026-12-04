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


def fix_group_list(value: str) -> str:
    """Give the hybrid group(s) a tuple of their own, in front. Never removes
    a group: every name in the input appears in the output."""
    kind = classify_group_list(value)
    if kind in ("ok", "default", "removed"):
        return value
    tuples = parse_groups(value.strip())
    if kind == "classical":
        new = [[TLS_HYBRID_DEFAULT]] + tuples
    else:  # flat: pull existing hybrids out into a first tuple
        hybrids = [t for tup in tuples for t in tup if is_hybrid(t)]
        rest = [[t for t in tup if not is_hybrid(t)] for tup in tuples]
        new = [hybrids] + [t for t in rest if t]
    out = render_groups(new)
    assert_no_group_removed(value, out)
    return out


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
