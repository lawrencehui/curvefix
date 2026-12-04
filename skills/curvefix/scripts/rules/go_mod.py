"""P0: go.mod that leaves ML-KEM off: a `go` line older than 1.24 (fixable),
or an explicit `godebug tlsmlkem=0` at any go line (report only).

The Go toolchain sets GODEBUG defaults from the main module's go line
(go.dev/doc/godebug). tlsmlkem changed in Go 1.24 with old value 0, so a module
declaring `go 1.23` or older negotiates classical key exchange for every TLS
connection it makes or accepts, even when built with Go 1.24 to 1.26, and even
if CurvePreferences names X25519MLKEM768 (Go 1.27 lets an explicit
CurvePreferences override it). The fix adds `godebug tlsmlkem=1`, which leaves
every other GODEBUG default alone (bumping the go line would change them all).
"""
from __future__ import annotations

import re

from curvefix_core import Finding, Rule, line_of

GO_LINE_RE = re.compile(r"(?m)^go[ \t]+(\d+)\.(\d+)")
GODEBUG_RE = re.compile(r"(?m)^godebug\b[^\n]*tlsmlkem\s*=\s*(\d)|^\s+tlsmlkem\s*=\s*(\d)")
GODEBUG_BLOCK_RE = re.compile(r"(?m)^godebug[ \t]*\([ \t]*\n")


def scan(path, text):
    m = GO_LINE_RE.search(text)
    if not m:
        return
    major, minor = int(m.group(1)), int(m.group(2))
    # An explicit setting wins over the go line's default, whatever the go line
    # says (OpenTofu sets tlsmlkem=0 on go 1.27), so check it first.
    dbg = GODEBUG_RE.search(text)
    if dbg:
        val = dbg.group(1) or dbg.group(2)
        if val == "1":
            return
        at = dbg.start() + dbg.group(0).index("tlsmlkem")
        yield Finding("go.mod.tlsmlkem_off", "P0", "go", path, line_of(text, at), dbg.group(0).strip(),
                      "go.mod explicitly sets tlsmlkem=0, turning post-quantum key exchange off. Someone chose this; check why before changing it.",
                      reference="references/go.md")
        return
    if (major, minor) >= (1, 24):
        return
    block = GODEBUG_BLOCK_RE.search(text)
    if block:
        span = (block.end(), block.end())
        repl = "\ttlsmlkem=1\n"
    else:
        span = (len(text), len(text))
        repl = ("" if text.endswith("\n") else "\n") + "\ngodebug tlsmlkem=1\n"
    yield Finding("go.mod.tlsmlkem_default_off", "P0", "go", path, line_of(text, m.start()), m.group(0),
                  f"go.mod declares go {major}.{minor}, so GODEBUG tlsmlkem defaults to 0 and every TLS connection "
                  "this module makes or serves is classical, even on a Go 1.24+ toolchain.",
                  fixable=True, span=span, replacement=repl,
                  requires="Go 1.24+ toolchain (the godebug directive needs 1.23+).",
                  verify="go list -f '{{.DefaultGODEBUG}}' . | tr , '\\n' | grep tlsmlkem   # expect tlsmlkem=1 or no entry",
                  reference="references/go.md")


RULES = [Rule("go.mod.tlsmlkem", "go", "go.mod go line below 1.24 turns ML-KEM off",
              lambda p: p.rsplit("/", 1)[-1] == "go.mod", scan)]
