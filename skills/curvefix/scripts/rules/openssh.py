"""P0: OpenSSH KexAlgorithms lists that leave out post-quantum key exchange."""
from __future__ import annotations

import re

import curvefix_core
from curvefix_core import Finding, Rule, is_doc, line_of

PQ_KEX = ("mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com")
NIST_PQ = "mlkem768x25519-sha256"
SNTRUP = "sntrup761x25519-sha512@openssh.com"
# An unknown name in a plain KexAlgorithms list stops sshd (and ssh), so what
# the fix may add depends on the OpenSSH version, which only the user can see:
#   9.9+       mlkem768x25519-sha256 (NIST) and sntrup761 as a fallback
#   8.5 - 9.8  sntrup761 only
#   older      nothing: no post-quantum key exchange exists, upgrade first
# Without --openssh the finding is reported and nothing is changed.
MLKEM_SINCE = (9, 9)
SNTRUP_SINCE = (8, 5)

KEX_RE = re.compile(r"(?mi)^[ \t]*KexAlgorithms[ \t]+(?:=[ \t]*)?(\S+)")
# Every SSH key-exchange name is lower case and has a '-' in it. Anything else
# after KexAlgorithms is code, not a list: a Nix option definition
# (KexAlgorithms = lib.mkOption), a template ({{ var }}, ${...}) or null.
KEX_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.@_]*-[a-z0-9.@_-]+$")
NIX_LIST_RE = re.compile(r"(?mi)^[ \t]*(?:[\w.\"-]+\.)?KexAlgorithms[ \t]*=[ \t]*\[([^\]]*)\][ \t]*;")
REQ = "OpenSSH 9.9+ on both ends for mlkem768x25519-sha256 (8.5+ for sntrup761); sshd -t rejects unknown names on older builds."
VERIFY = "sshd -t -f FILE, keep a logged-in session open, reload, then: ssh -vv HOST true 2>&1 | grep 'kex: algorithm'"


def fix_prepend(version):
    """Names the fix may put in front for this OpenSSH version, or None."""
    if version is None or version < SNTRUP_SINCE:
        return None
    return [NIST_PQ, SNTRUP] if version >= MLKEM_SINCE else [SNTRUP]


def _unfixable_reason(version):
    if version is None:
        return (" Not changed automatically: an unknown name stops sshd, so the fix depends on the"
                " OpenSSH version. Check `sshd -V` (server) or `ssh -V` (client), then run fix --openssh VERSION.")
    return " OpenSSH before 8.5 has no post-quantum key exchange: upgrade OpenSSH first."


def scan(path, text):
    if path.lower().endswith(".nix"):
        yield from _scan_nix(path, text)
        return
    for m in KEX_RE.finditer(text):
        value = m.group(1)
        algos = [a for a in value.lstrip("+-^").split(",") if a]
        if not algos or not all(KEX_NAME_RE.match(a) for a in algos):
            continue  # not a literal list (Nix/Ansible/template code)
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
        version = curvefix_core.OPENSSH_VERSION
        prepend = fix_prepend(version)
        fixable = prepend is not None and not is_doc(path)
        msg = "KexAlgorithms has no post-quantum key exchange."
        if prepend is None and not is_doc(path):
            msg += _unfixable_reason(version)
        new = ",".join(prepend + algos) if fixable else None
        yield Finding("ssh.kex.classical", "P0", "openssh", path, line_of(text, m.start(1)),
                      m.group(0).strip(), msg,
                      fixable=fixable, span=(m.start(1), m.end(1)) if fixable else None,
                      replacement=new, requires=REQ, verify=VERIFY,
                      reference="references/openssh.md")


def _scan_nix(path, text):
    """NixOS / home-manager: report a literal list (KexAlgorithms = [ "a" "b" ];).
    Option definitions and expressions are code, not settings, and are skipped.
    Never auto-fixed: the right names depend on the pinned OpenSSH package."""
    for m in NIX_LIST_RE.finditer(text):
        body = re.sub(r"#[^\n]*", "", m.group(1))
        names = re.findall(r'"([^"]*)"', body)
        if not names or re.sub(r'"[^"]*"', "", body).strip() or not all(KEX_NAME_RE.match(n) for n in names):
            continue  # not a plain list of string literals
        if any(n in PQ_KEX for n in names):
            continue
        yield Finding("ssh.kex.classical", "P0", "openssh", path, line_of(text, m.start(1)),
                      m.group(0).strip()[:200],
                      "KexAlgorithms has no post-quantum key exchange. Add \"mlkem768x25519-sha256\" (OpenSSH 9.9+)"
                      " or \"sntrup761x25519-sha512@openssh.com\" (8.5+) at the front of the list by hand.",
                      requires=REQ, verify=VERIFY, reference="references/openssh.md")


CODE_SUFFIXES = (".go", ".py", ".js", ".ts", ".rs", ".c", ".h", ".java", ".rb", ".swift")


def applies(p):
    pl = p.lower()
    return ("ssh" in pl and not pl.endswith(CODE_SUFFIXES)) or pl.endswith(".nix")


RULES = [Rule("ssh.kex", "openssh", "OpenSSH KexAlgorithms without post-quantum key exchange", applies, scan)]
