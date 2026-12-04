"""P0: TLS servers whose group list leaves out the hybrid post-quantum group.

Covers every place that hands a string straight to OpenSSL's group-list
parser: nginx ssl_ecdh_curve, Apache SSLOpenSSLConfCmd Groups/Curves, HAProxy
curves / ssl-default-bind-curves, Node.js ecdhCurve.
"""
from __future__ import annotations

import re

import curvefix_core
from curvefix_core import (
    Finding, Rule, classify_group_list, fix_group_list, is_doc, line_of,
)

TEMPLATE_RE = re.compile(r"(\{\{|\{%|<%|\$\{|\$[A-Za-z_])")

MESSAGES = {
    "classical": "TLS group list has no post-quantum hybrid; key exchange is classical only.",
    "flat": ("Hybrid group shares a tier with classical groups, so clients that "
             "send only an X25519 key share are served classical X25519."),
    "removed": "Group list explicitly removes the post-quantum hybrid.",
}

OPENSSL_REQ = "TLS library must be OpenSSL 3.5+: the '/' tiers and the X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 names all arrived in 3.5."


def _finding(rule_id, stack, path, text, vstart, vend, value, ref, verify, requires=OPENSSL_REQ, quote=""):
    kind = classify_group_list(value)
    if kind == "ok" and curvefix_core.FIX_MODE == "strongest" and not TEMPLATE_RE.search(value) \
            and not is_doc(path) and fix_group_list(value) != value:
        # Already post-quantum; reported only under 'fix --strongest', which
        # the user asked for, so it can be re-ordered strongest first.
        return Finding(
            rule_id=rule_id, priority="P2", stack=stack, path=path,
            line=line_of(text, vstart), match=text[vstart:vend],
            message="Already post-quantum; --strongest re-orders it one tier per security strength.",
            fixable=True, span=(vstart, vend), replacement=quote + fix_group_list(value) + quote,
            requires=requires, verify=verify, reference=ref,
        )
    if kind in ("ok", "default"):
        return None
    templated = bool(TEMPLATE_RE.search(value))
    fixable = kind in ("classical", "flat") and not templated and not is_doc(path)
    msg = MESSAGES[kind]
    if templated:
        msg += " Value is templated: fix the variable's default, not the rendered file."
    replacement = None
    if fixable:
        replacement = quote + fix_group_list(value) + quote
    return Finding(
        rule_id=rule_id, priority="P0", stack=stack, path=path,
        line=line_of(text, vstart), match=text[vstart:vend], message=msg,
        fixable=fixable, span=(vstart, vend) if fixable else None,
        replacement=replacement, requires=requires, verify=verify,
        reference=ref,
    )


def _unquote(raw: str):
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        return raw[1:-1], raw[0]
    return raw, ""


# ---- nginx ---------------------------------------------------------------
NGINX_RE = re.compile(r"(?m)^[ \t]*ssl_ecdh_curve[ \t]+([^;\n]+?)[ \t]*;")


def scan_nginx(path, text):
    for m in NGINX_RE.finditer(text):
        raw = m.group(1)
        value, q = _unquote(raw)
        f = _finding("tls.nginx.ssl_ecdh_curve", "nginx", path, text, m.start(1), m.end(1), value,
                     "references/nginx.md",
                     "nginx -t && openssl s_client -connect HOST:443 -groups '*X25519:X25519MLKEM768' </dev/null 2>/dev/null | grep -i 'group'",
                     quote=q)
        if f:
            yield f


# ---- Apache httpd --------------------------------------------------------
APACHE_RE = re.compile(r"(?mi)^[ \t]*SSLOpenSSLConfCmd[ \t]+(?:Groups|Curves)[ \t]+(\"[^\"\n]*\"|\S+)")


def scan_apache(path, text):
    for m in APACHE_RE.finditer(text):
        value, q = _unquote(m.group(1))
        f = _finding("tls.apache.groups", "apache", path, text, m.start(1), m.end(1), value,
                     "references/apache.md",
                     "apachectl configtest && restart, then the openssl s_client check (configtest does not load OpenSSL groups)",
                     quote=q)
        if f:
            yield f


# ---- HAProxy -------------------------------------------------------------
HAPROXY_GLOBAL_RE = re.compile(r"(?m)^[ \t]*(?:ssl-default-bind-curves|ssl-default-server-curves)[ \t]+(\S+)")
HAPROXY_BIND_RE = re.compile(r"(?m)^[ \t]*(?:bind|server|default-server)\b[^\n#]*?[ \t]curves[ \t]+(\S+)")


def scan_haproxy(path, text):
    for rx in (HAPROXY_GLOBAL_RE, HAPROXY_BIND_RE):
        for m in rx.finditer(text):
            value, q = _unquote(m.group(1))
            f = _finding("tls.haproxy.curves", "haproxy", path, text, m.start(1), m.end(1), value,
                         "references/haproxy.md", "haproxy -c -f haproxy.cfg, reload, then the openssl s_client check",
                         quote=q)
            if f:
                yield f


# ---- Node.js -------------------------------------------------------------
NODE_RE = re.compile(r"""ecdhCurve\s*:\s*(['"`])([^'"`\n]+)\1""")


def scan_node(path, text):
    for m in NODE_RE.finditer(text):
        value = m.group(2)
        f = _finding("tls.node.ecdhCurve", "node", path, text, m.start(2), m.end(2), value,
                     "references/node.md",
                     "node -p process.versions.openssl (must be 3.5+), run tests, then the openssl s_client check",
                     requires="Node.js bundling OpenSSL 3.5+ (check process.versions.openssl).")
        if f:
            yield f


def _nginx_file(p):
    pl = p.lower()
    return ("nginx" in pl or pl.endswith((".conf", ".conf.j2", ".conf.erb", ".conf.tmpl", ".conf.template", ".jnj", ".j2", ".erb", ".tmpl", ".template", ".conf.txt"))) and not pl.endswith((".py", ".go", ".js", ".ts", ".c", ".h"))


def _apache_file(p):
    pl = p.lower()
    return pl.endswith((".conf", ".conf.j2", ".conf.erb", ".htaccess", ".j2", ".erb", ".tmpl", ".template", ".inc")) or "apache" in pl or "httpd" in pl


def _haproxy_file(p):
    pl = p.lower()
    return "haproxy" in pl or pl.endswith((".cfg", ".cfg.j2", ".cfg.tpl", ".cfg.tmpl"))


def _node_file(p):
    return p.lower().endswith((".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"))


RULES = [
    Rule("tls.nginx.ssl_ecdh_curve", "nginx", "nginx ssl_ecdh_curve without a post-quantum tier", _nginx_file, scan_nginx),
    Rule("tls.apache.groups", "apache", "Apache SSLOpenSSLConfCmd Groups/Curves without a post-quantum tier", _apache_file, scan_apache),
    Rule("tls.haproxy.curves", "haproxy", "HAProxy curves without a post-quantum tier", _haproxy_file, scan_haproxy),
    Rule("tls.node.ecdhCurve", "node", "Node.js ecdhCurve without a post-quantum tier", _node_file, scan_node),
]
