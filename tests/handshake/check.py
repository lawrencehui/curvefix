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
  I4  On OpenSSH older than 9.9 the fixed sshd config is rejected by sshd -t
      (the version gate is real), and on 10.x it is accepted.
"""
import sys
from collections import defaultdict

HYBRID = "X25519MLKEM768"
SSH_PQ = "mlkem768x25519-sha256"
PQ_CLIENTS = {"pqfirst", "x25519first", "default-client"}
# variant after fix -> variant before fix
PAIRS = {"fixed": "before", "fixflat": "flat", "classical-fixed": "classical", "flat-fixed": "flat",
         "curvepref-fixed": "curvepref-before", "oldgomod-fixed": "oldgomod-before", "both-fixed": "both-curveonly"}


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
                want = SSH_PQ if stack.startswith("ssh") else HYBRID
                if got != want:
                    errors.append(f"I1 {stack} {variant} {client}: got {got}, want {want}")
            elif client in before and got != before[client]:
                errors.append(f"I2 {stack} {variant} {client}: got {got}, before fix {before[client]}")
            elif got == "FAIL":
                errors.append(f"I2 {stack} {variant} {client}: handshake failed")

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
    if res.get(("go", "oldboth-bumped"), {}).get("vet") == "FAIL":
        errors.append("go: go vet failed after raising the go line and re-running curvefix")

    checks += 2
    ssh_old = res.get(("ssh-9.7", "fixed"), {})
    if not any(k.startswith("FAIL") or v.startswith("FAIL") for k, v in ssh_old.items()):
        errors.append(f"I4 ssh-9.7: fixed config was not rejected: {ssh_old}")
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
