"""P0: Caddyfile `curves` lists that leave out x25519mlkem768.

Caddy 2.10+ offers x25519mlkem768 by default; setting `curves` replaces the
default list, so a hardened Caddyfile can switch post-quantum off. Names are
lowercase, space-separated, and order is irrelevant (caddytls/values.go).
"""
from __future__ import annotations

import re

from curvefix_core import Finding, Rule, line_of

CURVES_RE = re.compile(r"(?m)^[ \t]*curves[ \t]+([^\n{}#]+?)[ \t]*$")


def scan(path, text):
    for m in CURVES_RE.finditer(text):
        names = m.group(1).split()
        if "x25519mlkem768" in names:
            continue
        yield Finding("tls.caddy.curves", "P0", "caddy", path, line_of(text, m.start(1)), m.group(0).strip(),
                      "Caddy `curves` replaces the default list and leaves out x25519mlkem768.",
                      fixable=True, span=(m.start(1), m.end(1)),
                      replacement="x25519mlkem768 " + m.group(1),
                      requires="Caddy 2.10+ (x25519mlkem768 is rejected as an unknown curve on older builds).",
                      verify="caddy validate --config Caddyfile, reload, then the openssl s_client check",
                      reference="references/caddy.md")


RULES = [Rule("tls.caddy.curves", "caddy", "Caddyfile curves without x25519mlkem768",
              lambda p: p.rsplit("/", 1)[-1].lower().startswith("caddyfile"), scan)]
