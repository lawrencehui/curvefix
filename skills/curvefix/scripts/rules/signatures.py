"""P1: 256-bit elliptic-curve signatures and keys. Report only, never auto-fixed.

Changing a signature algorithm or key spec rotates keys, breaks verifiers and,
for Terraform, can destroy and recreate key resources. curvefix reports these
with a stopgap and leaves the change to a human.

Each finding is checked against known external constraints: if a third party
mandates the algorithm (Apple APNs token auth, Web Push VAPID), the finding is
marked external and the advice is to leave it alone.
"""
from __future__ import annotations

import re

from curvefix_core import Finding, Rule, is_doc, line_of

CODE = (".go", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rs", ".java", ".kt",
        ".swift", ".rb", ".php", ".cs", ".scala", ".ex", ".exs")

# Word-bounded so AES256 / HS256-like tokens never match.
JWT_RE = re.compile(r"(?<![A-Za-z0-9_])(ES256K?|EdDSA|Ed25519)(?![A-Za-z0-9_])")
JWT_CONTEXT = re.compile(r"(?i)\b(jwt|jws|jose|jsonwebtoken|alg|algorithm|Algorithm::|SigningMethod|signing_method|jwk)\b")

EXTERNAL = [
    (re.compile(r"(?i)\bapns\b|api\.push\.apple\.com|api\.sandbox\.push\.apple\.com|apple-push"),
     "Apple APNs token authentication requires ES256; this cannot be changed from your side."),
    (re.compile(r"(?i)\bapp ?store ?(server|connect)\b|\bappstore\b|storekit|appstoreconnect|JWSTransaction|signedTransactionInfo|AppleRootCA"),
     "Apple's App Store Server API and App Store Connect API require ES256 JWTs, and Apple signs its JWS transactions with ES256; this cannot be changed from your side."),
    (re.compile(r"(?i)\bvapid\b|web-?push|pushManager|applicationServerKey"),
     "Web Push VAPID (RFC 8292) requires ES256 on P-256; this cannot be changed from your side."),
]

TF_CURVE_RE = re.compile(r'(?m)^[ \t]*ecdsa_curve[ \t]*=[ \t]*"P256"')
TF_KMS_RE = re.compile(r'(?m)^[ \t]*customer_master_key_spec[ \t]*=[ \t]*"ECC_NIST_P256"')
TF_ALG_RE = re.compile(r'(?m)^[ \t]*algorithm[ \t]*=[ \t]*"ED25519"')
CM_RE = re.compile(r"(?ms)privateKey:\s*\n(?P<body>(?:[ \t]+\S[^\n]*\n?){1,6})")
SSH_KEY_RE = re.compile(r"(?m)^(?:[^#\n]*\s)?(ssh-ed25519|ecdsa-sha2-nistp256)\s+AAAA")
SWIFT_RE = re.compile(r"\b(P256|Curve25519)\.(Signing|KeyAgreement)\b")

P1_REF = "references/signatures.md"


def _external(text):
    for rx, why in EXTERNAL:
        if rx.search(text):
            return why
    return None


def scan_code(path, text):
    ext_why = _external(text)
    seen_lines = set()
    for m in JWT_RE.finditer(text):
        ln = line_of(text, m.start())
        if ln in seen_lines:
            continue
        start = text.rfind("\n", 0, m.start()) + 1
        end = text.find("\n", m.end())
        line = text[start:end if end != -1 else len(text)]
        window = text[max(0, m.start() - 300): m.end() + 300]
        if not JWT_CONTEXT.search(window):
            continue
        seen_lines.add(ln)
        alg = m.group(1)
        if ext_why:
            yield Finding("sig.jwt.external", "P2", "jwt", path, ln, line.strip()[:160],
                          f"{alg} here looks imposed by a third party. {ext_why} Leave it.",
                          external=True, reference=P1_REF)
        else:
            yield Finding("sig.jwt.256bit", "P1", "jwt", path, ln, line.strip()[:160],
                          f"{alg} is a 256-bit elliptic-curve signature. If you control both signer and verifiers, "
                          "plan a move to ES384 now (stopgap) and ML-DSA when your JOSE library supports it.",
                          requires="Both signer and every verifier must accept the new alg; rotate keys and publish a new JWKS.",
                          reference=P1_REF)
    if path.endswith(".swift"):
        for m in SWIFT_RE.finditer(text):
            kind = m.group(2)
            pr = "P0" if kind == "KeyAgreement" else "P1"
            msg = ("CryptoKit key agreement on a 256-bit curve with no post-quantum hybrid. "
                   "iOS/macOS 26 CryptoKit has ML-KEM; this needs a protocol change, not a one-line fix."
                   if kind == "KeyAgreement" else
                   "CryptoKit signing on a 256-bit curve. iOS/macOS 26 CryptoKit has ML-DSA; plan a migration.")
            yield Finding(f"sig.swift.{kind.lower()}", pr, "swift", path, line_of(text, m.start()),
                          m.group(0), msg, external=bool(ext_why), reference=P1_REF)


def scan_tf(path, text):
    for rx, what in ((TF_CURVE_RE, "tls_private_key with ecdsa_curve P256"),
                     (TF_KMS_RE, "KMS key spec ECC_NIST_P256"),
                     (TF_ALG_RE, "tls_private_key with algorithm ED25519")):
        for m in rx.finditer(text):
            yield Finding("sig.terraform.256bit", "P1", "terraform", path, line_of(text, m.start()),
                          m.group(0).strip(),
                          f"{what}. Changing it replaces the key (terraform will destroy and recreate it): "
                          "plan a new key alongside, then cut over. P-384 is the CNSA 1.0 stopgap.",
                          reference=P1_REF)


def scan_yaml(path, text):
    if "cert-manager" not in text and "kind: Certificate" not in text:
        return
    for m in CM_RE.finditer(text):
        body = m.group("body")
        if re.search(r"algorithm:\s*ECDSA", body) and re.search(r"size:\s*256\b", body):
            yield Finding("sig.certmanager.p256", "P1", "cert-manager", path, line_of(text, m.start()),
                          "privateKey: ECDSA 256",
                          "cert-manager Certificate uses ECDSA P-256. size: 384 is the stopgap; it takes effect on the next renewal.",
                          reference=P1_REF)


def scan_ssh_keys(path, text):
    for m in SSH_KEY_RE.finditer(text):
        yield Finding("sig.ssh.key", "P1", "ssh-keys", path, line_of(text, m.start(1)), m.group(1),
                      "256-bit SSH key. OpenSSH 10.6+ supports the hybrid ssh-mldsa44-ed25519; add one alongside and keep this key for older peers.",
                      reference=P1_REF)


def _code(p):
    return p.lower().endswith(CODE) and not is_doc(p)


def _tf(p):
    return p.lower().endswith((".tf", ".tf.json"))


def _yaml(p):
    return p.lower().endswith((".yaml", ".yml"))


def _sshkeys(p):
    base = p.lower().rsplit("/", 1)[-1]
    return base.endswith(".pub") or base.startswith("authorized_keys")


RULES = [
    Rule("sig.code", "jwt", "256-bit EC signatures in code (JWT, CryptoKit)", _code, scan_code),
    Rule("sig.terraform", "terraform", "256-bit EC keys in Terraform", _tf, scan_tf),
    Rule("sig.certmanager", "cert-manager", "cert-manager ECDSA P-256 certificates", _yaml, scan_yaml),
    Rule("sig.ssh_keys", "ssh-keys", "256-bit SSH public keys", _sshkeys, scan_ssh_keys),
]
