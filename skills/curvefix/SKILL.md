---
name: curvefix
description: Find and fix classical-only key exchange and 256-bit elliptic-curve signatures in a codebase, in the priority order of the December 2026 NSA post-quantum advisory, by adding hybrid ML-KEM (X25519MLKEM768, mlkem768x25519-sha256) without removing anything. Use when the user mentions post-quantum, PQC, ML-KEM, X25519MLKEM768, harvest-now-decrypt-later, the NSA advisory PP-26-4956, CNSA 2.0, or asks to harden TLS/SSH config, ssl_ecdh_curve, CurvePreferences, KexAlgorithms, ecdhCurve, Caddy curves, or JWT ES256/EdDSA.
license: MIT
---

# curvefix

You fix post-quantum gaps in the repository you are working in. A bundled
scanner finds them; you check the preconditions, apply the fixes, prove they
work, and report what is left for a human.

## Rules that never bend

1. **Never remove a group or algorithm.** Every fix adds the hybrid and keeps
   the classical fallback, so no existing client is locked out. The scanner
   refuses any fix that would drop one; do not hand-edit around that.
2. **Never auto-fix signatures or keys (P1).** Changing a JWT alg, a key spec
   or a certificate key rotates keys and can break verifiers; Terraform will
   destroy and recreate keys. Report them with the stopgap and stop.
3. **Never touch an algorithm a third party mandates.** Apple APNs token auth,
   the App Store Server API and Web Push VAPID require ES256, and Route 53
   DNSSEC requires an ECC_NIST_P256 KMS key. The scanner marks these
   `external`; leave them and say why.
4. **Check the version gate before writing a fix** (step 2). A fix applied to a
   server whose TLS library or OpenSSH is too old stops that server starting.
5. **Never claim a fix works without its verify step passing.** If you cannot
   run the check (no Docker, no server binary), say "applied, not verified".

## Workflow

### 1. Scan

```bash
python3 <skill-dir>/scripts/curvefix.py scan . --fail-on none
```

`<skill-dir>` is the folder holding this file. Use `--json` to parse
results. Priorities:

- **P0** key exchange with no post-quantum hybrid. Recorded traffic can be
  decrypted later, so this is the urgent class. Auto-fixable for nginx, Apache,
  HAProxy, Caddy, Node.js, OpenSSH, Go `CurvePreferences` and Go `go.mod`.
- **P1** 256-bit elliptic-curve signatures and keys you control (JWT
  ES256/EdDSA, Terraform, KMS, cert-manager, SSH keys, CryptoKit). Report only.
- **P2** informational: external mandates, sntrup-only SSH.

Skim each finding. Files under `test/`, `docs/`, examples and vendored code
may not be deployed: say so and ask before changing them.

### 2. Check the version gate for every P0 you will fix

Find what the config actually runs on: the Dockerfile base image, the
package pin, CI image, `go.mod`, `.nvmrc`, `engines`, the OS image in
Terraform or Ansible. If it is running locally, ask the binary.

| Stack | Needs | How to check |
|---|---|---|
| nginx, Apache, HAProxy | linked OpenSSL 3.5+ (`/` tiers and X25519MLKEM768 both arrived in 3.5) | `nginx -V 2>&1 \| grep -i openssl`, `httpd -V`, `haproxy -vv \| grep -i openssl` |
| Node.js | bundled OpenSSL 3.5+: Node 22.20+, 24.5+, 25, 26 | `node -p process.versions.openssl` |
| Caddy | 2.10+ | `caddy version` |
| OpenSSH | 9.9+ for `mlkem768x25519-sha256`, 8.5+ for `sntrup761x25519-sha512@openssh.com` (an unknown name stops sshd); pass it as `--openssh` | `ssh -V`, `sshd -V` |
| Go | toolchain 1.24+ | `go version`, the `toolchain` line, the CI image |

If the gate fails, **do not apply the fix**. The real fix is upgrading the
library or image; say that, and name the version that would satisfy it. On
OpenSSL 3.0 to 3.4 there is no config-only fix: those versions have no
ML-KEM, and the `/` syntax makes them fail to load the config.

### 3. Fix

Preview, then write:

```bash
python3 <skill-dir>/scripts/curvefix.py fix .            # unified diff, changes nothing
python3 <skill-dir>/scripts/curvefix.py fix . --write    # apply
python3 <skill-dir>/scripts/curvefix.py fix . --write --rule tls.nginx.ssl_ecdh_curve   # one rule
python3 <skill-dir>/scripts/curvefix.py fix . --write --strongest   # strongest first (opt-in)
python3 <skill-dir>/scripts/curvefix.py fix . --write --openssh 9.6  # SSH lists: required, see below
```

What the fixes do (details and sources in `references/`):

- **OpenSSL group lists** (nginx `ssl_ecdh_curve`, Apache
  `SSLOpenSSLConfCmd Groups|Curves`, HAProxy `curves`, Node `ecdhCurve`): put
  the three OpenSSL 3.5 hybrids in a tier of their own in front,
  `*X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024/*<original list>`.
  The `*` marks the key shares a client sends (servers ignore it, clients
  ignore `/`), so the same list is right when the setting is a client's, such
  as HAProxy `ssl-default-server-curves` or a Node `tls.connect`: it shares the
  hybrid and the group it shared before. Without the `*`, a client using the
  fixed list costs every classical server an extra round trip. Tested.
  Clients without post-quantum support see no change. A flat
  `X25519MLKEM768:X25519:...` list is also rewritten: OpenSSL accepts any key
  share in the current tier without asking for a better one, so a client that
  predicts only X25519 is served classical X25519. Tested.
- **Strongest first, only when the user asks for it**: `fix --strongest`
  orders the list one tier per security strength,
  `SecP384r1MLKEM1024/X25519MLKEM768:SecP256r1MLKEM768/secp384r1/X25519:prime256v1`.
  Say what it costs before using it: classical clients that also support a
  stronger group take an extra round trip and switch to it (for example
  X25519 to P-384). Never choose it for the user.
- **Caddy**: prepend `x25519mlkem768` to `curves` (the only hybrid name Caddy
  2.11.9 accepts; others fail `caddy validate`).
- **OpenSSH**: only with `--openssh VERSION` (from `sshd -V` for `sshd_config`,
  `ssh -V` for `ssh_config`), because one unknown name stops sshd. 9.9+:
  prepend `mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com`;
  8.5 to 9.8: prepend `sntrup761x25519-sha512@openssh.com`; older: report,
  the fix is an upgrade. Without the flag SSH findings are reported only.
  Nix files: a literal `KexAlgorithms = [ ... ];` list is reported, never
  edited; option definitions and expressions are skipped.
- **Go**: add `godebug tlsmlkem=1` to a `go.mod` whose `go` line is below
  1.24 (otherwise Go 1.24 to 1.26 make every TLS connection classical), and add
  `tls.X25519MLKEM768` to a `CurvePreferences` literal (plus
  `tls.SecP256r1MLKEM768` and `tls.SecP384r1MLKEM1024` when the go line is
  1.26+, since a Go 1.25 toolchain cannot compile them). In a module whose go
  line is below 1.24 the `CurvePreferences` finding is reported, not fixed:
  `go vet` rejects the constant there. Propose raising the go line to 1.24
  (it changes other GODEBUG defaults, so the user decides), then re-run.
  Tested on Go 1.26 against real repos.

A templated value (`{{ var }}`, `${VAR}`) is reported, not edited: find where
the variable gets its default and fix it there with the same transformation.
For an nginx `auto` or unset value nothing is needed on OpenSSL 3.5+, since the
library default already leads with X25519MLKEM768.

### 4. Verify

Run the finding's `verify` command, then the project's own build and tests.
For a running TLS server, the decisive check is a client that supports the
hybrid but predicts only X25519:

```bash
openssl s_client -connect HOST:PORT -tls1_3 -groups '*X25519:X25519MLKEM768' </dev/null 2>/dev/null | grep 'Negotiated TLS1.3 group'
# want: Negotiated TLS1.3 group: X25519MLKEM768
```

For SSH: `ssh -vv HOST true 2>&1 | grep 'kex: algorithm'` should show
`mlkem768x25519-sha256`. Keep an existing session open while reloading sshd.

### 5. Report

Give the user, in this order:

1. What you fixed (file:line, before and after) and how each was verified.
2. P0 findings you did not fix and why (version gate, template, docs file).
3. P1 findings as a short migration list with the stopgap from
   `references/signatures.md`.
4. External constraints you left alone, and the party that imposes them.

Do not describe P-256, X25519 or Ed25519 as broken. The advisory asks for them
to be inventoried; reading that as a weakness is an inference by some
cryptographers, not a published result.

## References

- `references/tls-groups.md`: the OpenSSL tier rule, with the test that proves it
- `references/nginx.md`, `references/apache.md`, `references/haproxy.md`,
  `references/caddy.md`, `references/node.md`, `references/openssh.md`,
  `references/go.md`
- `references/signatures.md`: P1 stopgaps and external mandates
- `scripts/rules/README.md`: adding a stack or language
