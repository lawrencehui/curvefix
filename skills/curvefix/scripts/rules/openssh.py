"""P0: OpenSSH KexAlgorithms lists that leave out post-quantum key exchange."""
from __future__ import annotations

import re

from curvefix_core import Finding, Rule, is_doc, line_of

PQ_KEX = ("mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com")
NIST_PQ = "mlkem768x25519-sha256"
# Prepended by the fix. sntrup761x25519-sha512@openssh.com is understood by
# every OpenSSH since 8.5, so it keeps a PQ fallback for older peers.
FIX_PREPEND = ["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com"]

KEX_RE = re.compile(r"(?mi)^[ \t]*KexAlgorithms[ \t]+(?:=[ \t]*)?(\S+)")
REQ = "OpenSSH 9.9+ on both ends for mlkem768x25519-sha256; sshd -t rejects unknown names on older builds."
VERIFY = "sshd -t -f FILE, keep a logged-in session open, reload, then: ssh -vv HOST true 2>&1 | grep 'kex: algorithm'"


def scan(path, text):
    for m in KEX_RE.finditer(text):
        value = m.group(1)
        algos = [a for a in value.lstrip("+-^").split(",") if a]
        op = value[0] if value[0] in "+-^" else ""
        names = [a.lower() for a in algos]
        has_mlkem = NIST_PQ in names
        has_pq = any(a in PQ_KEX for a in names)
        if op in ("+", "^"):
            continue  # edits the default list, which is post-quantum since 9.x
        if op == "-":
            if has_pq:
                yield Finding("ssh.kex.removed", "P0", "openssh", path, line_of(text, m.start(1)),
                              m.group(0).strip(), "KexAlgorithms removes post-quantum key exchange from the default list.",
                              requires=REQ, verify=VERIFY, reference="references/openssh.md")
            continue
        if has_mlkem:
            continue
        if has_pq:
            yield Finding("ssh.kex.sntrup_only", "P2", "openssh", path, line_of(text, m.start(1)),
                          m.group(0).strip(),
                          "Post-quantum via sntrup761 only (not NIST-standard); consider adding mlkem768x25519-sha256 in front.",
                          requires=REQ, verify=VERIFY, reference="references/openssh.md")
            continue
        fixable = not is_doc(path)
        new = ",".join(FIX_PREPEND + algos)
        yield Finding("ssh.kex.classical", "P0", "openssh", path, line_of(text, m.start(1)),
                      m.group(0).strip(), "KexAlgorithms has no post-quantum key exchange.",
                      fixable=fixable, span=(m.start(1), m.end(1)) if fixable else None,
                      replacement=new if fixable else None, requires=REQ, verify=VERIFY,
                      reference="references/openssh.md")


CODE_SUFFIXES = (".go", ".py", ".js", ".ts", ".rs", ".c", ".h", ".java", ".rb", ".swift")


def applies(p):
    pl = p.lower()
    return "ssh" in pl and not pl.endswith(CODE_SUFFIXES)


RULES = [Rule("ssh.kex", "openssh", "OpenSSH KexAlgorithms without post-quantum key exchange", applies, scan)]
