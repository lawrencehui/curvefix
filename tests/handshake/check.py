"""Check handshake results against the invariants curvefix promises.

Input lines: "<stack> <variant> <client> <result>".
Invariants:
  I1  After a fix, a client that supports the hybrid negotiates it, whether it
      sends a hybrid key share (pqfirst) or only an X25519 one (x25519first).
  I2  After a fix, every old client negotiates exactly what it did before
      (no lockout, no change for clients that cannot do post-quantum).
  I3  The flat-tier bug reproduces: with the hybrid in the same tier as X25519,
      an x25519first client gets classical X25519. If this stops reproducing,
      the test environment no longer exercises the bug and proves nothing.
  I4  With --openssh, the fixed sshd config passes sshd -t on 9.7 (sntrup761) and 10.x (ML-KEM)
  I5  'fix --strongest' (variants strongest, strongflat): no client fails, every
      hybrid-capable client gets a hybrid, the client offering all three gets
      SecP384r1MLKEM1024, and no classical client gets a weaker group than
      before. The P-384-capable client must move to secp384r1, or the mode
      did nothing and the test proves nothing.
  I6  The default fix adds the P-256 hybrid too: a client that supports only
      SecP256r1MLKEM768 and P-256 gets SecP256r1MLKEM768.
"""
import sys
from collections import defaultdict

HYBRID = "X25519MLKEM768"
SSH_PQ = "mlkem768x25519-sha256"
PQ_CLIENTS = {"pqfirst", "x25519first", "default-client", "gohybrids", "p256hybrid"}
TLS_HYBRIDS = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
STRONG = {"strongest": "before", "strongflat": "flat"}
# Security strength in bits (SP 800-57 Part 1 Rev 5 Table 2; RFC 7748 for X25519).
BITS = {"X25519": 128, "prime256v1": 128, "P-256": 128, "secp384r1": 192, "P-384": 192}
# variant after fix -> variant before fix
PAIRS = {"fixed": "before", "fixflat": "flat", "classical-fixed": "classical", "flat-fixed": "flat",
         "curvepref-fixed": "curvepref-before", "oldgomod-fixed": "oldgomod-before", "both-fixed": "both-curveonly",
         "go126-fixed": "go126-before"}


def main(path):
    res = defaultdict(dict)
    for line in open(path):
        parts = line.split()
        if len(parts) != 4:
            continue
        stack, variant, client, result = parts
        res[(stack, variant)][client] = result
    errors, checks = [], 0

    for (stack, variant), clients in res.items():
        if variant not in PAIRS:
            continue
        before = res.get((stack, PAIRS[variant]), {})
        for client, got in clients.items():
            checks += 1
            if client in PQ_CLIENTS:
                if stack == "ssh-9.7":
                    ok = got.startswith("sntrup761x25519-sha512")  # 9.7 has no ML-KEM
                elif stack.startswith("ssh"):
                    ok = got == SSH_PQ
                elif client == "p256hybrid":
                    ok = got == "SecP256r1MLKEM768"          # I6
                elif client == "gohybrids":
                    ok = got in TLS_HYBRIDS
                else:
                    ok = got == HYBRID
                if not ok:
                    errors.append(f"I1 {stack} {variant} {client}: got {got}")
            elif client in before and got != before[client]:
                errors.append(f"I2 {stack} {variant} {client}: got {got}, before fix {before[client]}")
            elif got == "FAIL":
                errors.append(f"I2 {stack} {variant} {client}: handshake failed")

    for (stack, variant), clients in res.items():
        if variant not in STRONG:
            continue
        before = res.get((stack, STRONG[variant]), {})
        for client, got in clients.items():
            checks += 1
            if got == "FAIL":
                errors.append(f"I5 {stack} {variant} {client}: handshake failed")
            elif client in PQ_CLIENTS:
                want = "SecP384r1MLKEM1024" if client == "gohybrids" else (
                    "SecP256r1MLKEM768" if client == "p256hybrid" else HYBRID)
                if got != want:
                    errors.append(f"I5 {stack} {variant} {client}: got {got}, want {want}")
            elif client in before and BITS.get(got, 0) < BITS.get(before[client], 0):
                errors.append(f"I5 {stack} {variant} {client}: got {got}, weaker than {before[client]} before")
        checks += 1
        if clients.get("p384capable") != "secp384r1":
            errors.append(f"I5 {stack} {variant}: p384capable got {clients.get('p384capable')}, strongest ordering had no effect")

    for stack in ("nginx", "haproxy", "apache"):
        for v in STRONG:
            checks += 1
            if (stack, v) not in res:
                errors.append(f"I5 {stack} {v}: missing (did the --strongest config fail to load?)")

    for (stack, variant), clients in res.items():
        if variant == "flat" and "x25519first" in clients:
            checks += 1
            if clients["x25519first"] == HYBRID:
                errors.append(f"I3 {stack}: flat-tier bug did not reproduce, test proves nothing")
        if variant == "both-curveonly":
            checks += 1
            if clients.get("pqfirst") == HYBRID:
                errors.append("I3 go: CurvePreferences-only fix unexpectedly enabled ML-KEM on old go.mod")

    checks += 1
    if res.get(("go", "gate125"), {}).get("build") != "rejected":
        errors.append(f"go: a Go 1.25 toolchain compiled tls.SecP256r1MLKEM768 ({res.get(('go', 'gate125'))}), so the go 1.26 gate is untested")
    checks += 1
    if res.get(("go", "gate125-fixed"), {}).get("build") != "ok":
        errors.append(f"go: a go 1.25 module fixed by curvefix did not build and vet on Go 1.25 ({res.get(('go', 'gate125-fixed'))})")
    checks += 2
    if res.get(("go", "go126-fixed"), {}).get("constants") != "all3":
        errors.append("go: go126-fixed did not get all three hybrid constants")
    if res.get(("go", "curvepref-fixed"), {}).get("constants") != "x25519only":
        errors.append("go: curvepref-fixed (go 1.25) got a Go 1.26 constant, which a Go 1.25 toolchain cannot compile")
    checks += 1
    if ("go", "go126-fixed") not in res or res[("go", "go126-fixed")].get("vet") == "FAIL":
        errors.append("go: go126-fixed missing or go vet failed")

    checks += 1
    if res.get(("go", "oldboth-bumped"), {}).get("vet") == "FAIL":
        errors.append("go: go vet failed after raising the go line and re-running curvefix")

    checks += 2
    # With --openssh 9.7 the fix adds sntrup761 only, so sshd must start and a
    # default 9.7 client must negotiate it (mlkem768x25519 would stop sshd).
    ssh_old = res.get(("ssh-9.7", "fixed"), {})
    if "sshd-t" in ssh_old or not ssh_old.get("default-client", "").startswith("sntrup761x25519-sha512"):
        errors.append(f"I4 ssh-9.7: fixed config rejected or not post-quantum: {ssh_old}")
    if ("ssh-10", "fixed") not in res or "sshd-t" in res[("ssh-10", "fixed")]:
        errors.append("I4 ssh-10: fixed config missing or rejected")

    expected_stacks = {"nginx", "haproxy", "apache", "ssh-10", "ssh-9.7", "go", "caddy", "node24", "node22"}
    seen = {s for s, _ in res}
    for s in sorted(expected_stacks - seen):
        errors.append(f"missing stack in results: {s} (did its container fail?)")

    for e in errors:
        print("FAIL", e)
    print(f"{checks} checks, {len(errors)} failures, stacks: {', '.join(sorted(seen))}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
