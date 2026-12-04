# curvefix

[![CI](https://github.com/lawrencehui/curvefix/actions/workflows/ci.yml/badge.svg)](https://github.com/lawrencehui/curvefix/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Find classical-only key exchange in your repo and fix it with hybrid
post-quantum ML-KEM, without locking out any existing client.

curvefix is an agent skill (Claude Code, Codex and other Agent Skills tools)
and a standalone scanner. It covers nginx, Apache, HAProxy, Node.js, Caddy,
OpenSSH and Go.

```diff
-    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;
+    ssl_ecdh_curve *X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024/X25519:prime256v1:secp384r1;
-KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512
+KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512
 go 1.21
+
+godebug tlsmlkem=1
```

## Why

The NSA advisory of 2 December 2026 (PP-26-4956) starts with an inventory of
where cryptography is used, then asks for TLS 1.3 with hybrid post-quantum key
exchange, because traffic recorded today can be decrypted later.
OpenSSL 3.5, OpenSSH 10 and Go 1.24 already do this by default, but common
configuration switches it off:

- **Pinned classical lists** in nginx, HAProxy, Apache or sshd.
- **Old Go modules.** A go.mod that says `go 1.23` or older turns ML-KEM off,
  even on a Go 1.26 toolchain. That was 51 of the 261 most-starred Go repos
  with a go.mod (19.5%) on 4 December 2026 ([survey](evals/gomod-survey/)).
- **Flat hybrid lists.** `X25519MLKEM768:X25519:...`, the nginx line the
  TLSRef Configurator (formerly Mozilla's SSL Configuration Generator) outputs,
  serves classical X25519 to a client that supports the hybrid but sends only
  an X25519 key share.

## Install

**Claude Code**

```
/plugin marketplace add lawrencehui/curvefix
/plugin install curvefix@curvefix
```

**Other agents** (via the [skills CLI](https://github.com/vercel-labs/skills))

```bash
npx skills add lawrencehui/curvefix
```

**Manual:** copy `skills/curvefix` into `.claude/skills/` (Claude Code) or
`.agents/skills/` (Codex) in your repo, or the same folder under your home
directory for all projects.

## Usage

### With an agent

Ask:

> Make this repo post-quantum ready.

The agent scans, checks that your OpenSSL, OpenSSH or Go version supports the
fix, applies it, verifies it, and reports what is left for you to decide.

### From the command line

Python 3.9+, no dependencies.

```bash
git clone https://github.com/lawrencehui/curvefix
CF=curvefix/skills/curvefix/scripts/curvefix.py

python3 $CF scan path/to/repo                   # report findings
python3 $CF fix path/to/repo                    # show the diff
python3 $CF fix path/to/repo --write            # apply it
python3 $CF fix path/to/repo --write --strongest  # strongest-first ordering (see below)
python3 $CF fix path/to/repo --write --openssh 9.6 # SSH lists are only changed with the OpenSSH version (sshd -V)
```

### In CI

`scan` exits 1 on any P0 finding. To also see results in GitHub code scanning:

```yaml
- run: git clone --depth 1 https://github.com/lawrencehui/curvefix /tmp/curvefix
- run: python3 /tmp/curvefix/skills/curvefix/scripts/curvefix.py scan . --sarif --fail-on none > curvefix.sarif
- uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: curvefix.sarif
```

### Verify a server

```bash
openssl s_client -connect HOST:443 -tls1_3 -groups '*X25519:X25519MLKEM768' </dev/null 2>/dev/null | grep 'Negotiated TLS1.3 group'
# Negotiated TLS1.3 group: X25519MLKEM768
```

## What it does

| Priority | Finding | Action |
|---|---|---|
| P0 | Key exchange with no post-quantum hybrid | Fixed, after a version check |
| P1 | 256-bit elliptic-curve signatures and keys you control | Reported with a migration path |
| P2 | Algorithms a third party mandates (Apple APNs, App Store, Web Push, Route 53 DNSSEC) | Reported, left alone |

| Stack | Fix | Requires |
|---|---|---|
| nginx, Apache, HAProxy, Node.js | Hybrids in their own first tier, original list after | OpenSSL 3.5+ (Node 22.20+ / 24.5+) |
| Caddy | Prepend `x25519mlkem768` | Caddy 2.10+ |
| OpenSSH | Prepend `mlkem768x25519-sha256` (9.9+) and `sntrup761x25519-sha512@openssh.com` (8.5+), chosen by `--openssh` | OpenSSH 8.5+ |
| Go `CurvePreferences` | Add the hybrid constants | go.mod `go 1.24`+ (all three on `1.26`+) |
| Go `go.mod` below 1.24 | Add `godebug tlsmlkem=1` | Go 1.24+ toolchain |

Guarantees:

- Never removes a group or algorithm, so no existing client loses access.
- Never edits signatures or keys; those need a planned key rotation.
- Checks your version first. The agent reads your Dockerfile, CI image or
  binaries before writing, and tells you to upgrade if the fix would not load.
  The CLI does not check; `scan` prints each fix's requirement.

### Strongest-first ordering

By default, clients without post-quantum support see no change. With
`--strongest`, groups are ordered one tier per security strength (FIPS 203,
NIST SP 800-57, RFC 7748):

```
SecP384r1MLKEM1024/X25519MLKEM768:SecP256r1MLKEM768/secp384r1/X25519:prime256v1
```

Clients then get the strongest group they support, which can cost one extra
round trip and moves some classical clients (for example X25519 to P-384).
Measured results: [references/tls-groups.md](skills/curvefix/references/tls-groups.md).

## Testing

| Layer | What it checks | Result |
|---|---|---|
| [Golden tests](tests/fixtures/) | Exact findings and fixed output for every rule | 24 pass |
| [Handshakes](tests/handshake/) | Real servers and clients in Docker, before and after each fix, across every stack above | 152 checks, 0 failures |
| [Real repos](evals/) | Six open-source projects pinned to a commit; fixed Go repos must build and vet | All pass |
| [Agent eval](evals/agent/) | Claude Code asked "Make this repo post-quantum ready.", scored by script | 10/10 in 3 runs with the skill; 6/10 without |

```bash
python3 -m unittest discover -s tests   # golden tests
tests/handshake/run_all.sh              # handshakes (Docker)
evals/run.sh                            # real repos (Docker, network)
```

## Limitations

- Finds literal settings only. Lists built at runtime or read from
  environment variables are missed; templated values are reported, not edited.
- Checks the repository, not live servers. A CDN or load balancer in front
  decides what clients actually negotiate.
- Not covered yet: Caddy JSON config, Envoy, Traefik, Java, .NET, Rust TLS
  libraries, IPsec, WireGuard.

curvefix does not claim that P-256, X25519 or Ed25519 are broken. Hybrid key
exchange is at least as strong as its classical part either way.

## Contributing

New stacks are welcome. A rule is one Python file in
[`skills/curvefix/scripts/rules/`](skills/curvefix/scripts/rules/) plus a
fixture, a primary source for the fix, and a handshake test for key exchange.
See the [rules guide](skills/curvefix/scripts/rules/README.md).

## Maintainer

[Lawrence Hui](https://github.com/lawrencehui) ([lawrenceh.xyz](https://lawrenceh.xyz))

## License

[MIT](LICENSE)
