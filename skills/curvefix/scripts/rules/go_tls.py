"""P0: Go crypto/tls CurvePreferences literals that leave out the hybrid.

Since Go 1.24 a nil CurvePreferences negotiates X25519MLKEM768 by default, so
the usual cause is a hardened config that pins a classical list.
"""
from __future__ import annotations

import re

from curvefix_core import Finding, Rule, line_of, nearest_go_version

CURVE_RE = re.compile(r"CurvePreferences\s*(?::|=)\s*\[\]\s*(\w+)\.CurveID\s*\{([^}]*)\}", re.S)
HYBRIDS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
REQ = "Go 1.24+ toolchain and a go.mod 'go' line of 1.24+ (older go lines default GODEBUG tlsmlkem=0); the P-256 and P-384 hybrids are added only on a go line of 1.26+."
VERIFY = "go build ./... && go test ./..., then the openssl s_client check against the running server"


def scan(path, text):
    for m in CURVE_RE.finditer(text):
        pkg, body = m.group(1), m.group(2)
        if any(h in body for h in HYBRIDS):
            continue
        if not body.strip():
            continue  # empty literal behaves like nil in Go: default list
        gv = nearest_go_version(path)
        # SecP256r1MLKEM768 and SecP384r1MLKEM1024 arrived in Go 1.26
        # (api/go1.26.txt): a Go 1.25 toolchain fails with "undefined:
        # tls.SecP256r1MLKEM768", while a go line of 1.26+ makes older
        # toolchains refuse to build the module. So they are added only where
        # go.mod says 1.26+. With no go.mod found, only X25519MLKEM768 (Go
        # 1.24) is added. (go vet does not flag these two on older go lines;
        # tested with Go 1.26.11, so vet is not the guard here.)
        names = HYBRIDS if gv is not None and gv >= (1, 26) else HYBRIDS[:1]
        # Insert the hybrids as the first elements, keeping the original layout.
        lead = re.match(r"\s*", body).group(0)
        if "\n" in lead:
            indent = lead.split("\n")[-1]
            new_body = lead + ("\n" + indent).join(f"{pkg}.{n}," for n in names) + "\n" + indent + body[len(lead):]
        else:
            new_body = lead + " ".join(f"{pkg}.{n}," for n in names) + " " + body[len(lead):]
        old_mod = gv is not None and gv < (1, 24)
        msg = "CurvePreferences pins classical curves only, which turns off Go's default X25519MLKEM768."
        if old_mod:
            msg += (f" Not auto-fixed: go.mod says go {gv[0]}.{gv[1]}, and go vet rejects tls.X25519MLKEM768 "
                    "below go 1.24. Raise the go line to 1.24+ (review the GODEBUG defaults that changes), then re-run.")
        yield Finding("go.tls.curve_preferences", "P0", "go", path, line_of(text, m.start()),
                      m.group(0).split("\n")[0].strip(), msg,
                      fixable=not old_mod, span=None if old_mod else (m.start(2), m.end(2)),
                      replacement=None if old_mod else new_body,
                      requires=REQ, verify=VERIFY, reference="references/go.md")


RULES = [Rule("go.tls.curve_preferences", "go", "Go CurvePreferences without X25519MLKEM768",
              lambda p: p.endswith(".go"), scan)]
