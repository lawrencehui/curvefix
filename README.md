# curvefix

**An agent skill that finds classical-only key exchange in your repo and fixes
it with hybrid post-quantum ML-KEM, without locking out a single client.**

Every fix curvefix makes has been checked with real TLS and SSH handshakes:
after the fix, clients that support post-quantum get it, and every old client
negotiates exactly what it did before.

```
$ python3 skills/curvefix/scripts/curvefix.py scan .
P0  deploy/nginx/site.conf:6  [tls.nginx.ssl_ecdh_curve] (fixable)
    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1
    Hybrid group shares a tier with classical groups, so clients that send only an X25519 key share are served classical X25519.
P0  go.mod:3  [go.mod.tlsmlkem_default_off] (fixable)
    go 1.21
    go.mod declares go 1.21, so GODEBUG tlsmlkem defaults to 0 and every TLS connection this module makes or serves is classical, even on a Go 1.24+ toolchain.
P0  deploy/ssh/sshd_config:4  [ssh.kex.classical] (fixable)
    KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512
    KexAlgorithms has no post-quantum key exchange.
P2  push/apns.ts:3  [sig.jwt.external] (external)
    ES256 here looks imposed by a third party. Apple APNs token authentication requires ES256 ...
```

## Why this exists

On 2 December 2026 the NSA published *Immediate Actions to Push Toward
Post-Quantum* (PP-26-4956). Its first ask is to turn on post-quantum key
exchange everywhere you can, because traffic recorded today can be decrypted
once a large enough quantum computer exists.

The good news: OpenSSL 3.5, OpenSSH 10, Go 1.24, Node 22.20+/24.5+ and Caddy
2.10 all negotiate hybrid ML-KEM **by default**. The bad news: config
switches it off. A GitHub code search turned up classical-only settings in
five well-known open-source projects, which are now part of the eval set (see
[evals](#how-we-know-it-works)).

There is also a subtler case. The nginx line that the
[TLSRef Configurator](https://github.com/tlsref/configurator) (formerly
Mozilla's SSL Configuration Generator) outputs for OpenSSL 3.5 under its
guideline 6.0, and that [pqc-doctor](https://github.com/cyberqtw/pqc-doctor)
recommends, is a flat list:

```nginx
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;   # one tier
```

OpenSSL treats a `:` list as one tier and accepts any key share the client
already sent in that tier. A client that supports the hybrid but sends only an
X25519 key share is served classical X25519. A client that sends a hybrid
share, as OpenSSL 3.5's default client does, gets the hybrid either way. We
have not yet identified a widely used client that sends only the X25519 share,
so the real-world reach of this case is unmeasured. curvefix writes the
tiered form, which makes the server ask that client for the hybrid:

```nginx
ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024/X25519:prime256v1:secp384r1;
```

The first tier holds the three hybrids OpenSSL 3.5 ships; everything after the
`/` is your original list, untouched.

Measured, not assumed (nginx, HAProxy and Apache on OpenSSL 3.5.10):

| Client | Flat list | curvefix's tiered list |
|---|---|---|
| sends hybrid + X25519 shares (OpenSSL 3.5 default client) | X25519MLKEM768 | X25519MLKEM768 |
| supports hybrid, sends only an X25519 share | **X25519** | **X25519MLKEM768** |
| X25519 only (no post-quantum) | X25519 | X25519 |
| P-256 only | P-256 | P-256 |

### Strongest first, if you want it

`curvefix fix --strongest` orders the list one tier per security strength
instead, for example
`SecP384r1MLKEM1024/X25519MLKEM768:SecP256r1MLKEM768/secp384r1/X25519:prime256v1`
(strengths from FIPS 203, NIST SP 800-57 Part 1 Rev 5 Table 2 and RFC 7748).
It is not the default because it changes things for clients that cannot do
post-quantum. Measured on the same three servers:

| Client | Default fix | `--strongest` |
|---|---|---|
| offers all three hybrids (like Go 1.26) | X25519MLKEM768 | SecP384r1MLKEM1024, after one extra round trip |
| classical, sends an X25519 share, also supports P-384 | X25519 (unchanged) | secp384r1, after one extra round trip |
| supports only the P-256 hybrid and P-256 | SecP256r1MLKEM768 | SecP256r1MLKEM768 |

Details and the full client table: [references/tls-groups.md](skills/curvefix/references/tls-groups.md).

## What it does

| Priority | What | Action |
|---|---|---|
| **P0** | Key exchange with no post-quantum hybrid | **Fixed**, after a version check |
| **P1** | 256-bit elliptic-curve signatures and keys you control | Reported with a stopgap, never edited |
| **P2** | Algorithms a third party mandates, sntrup-only SSH | Reported, left alone |

### P0 fixes

| Stack | Finds | Fix | Needs |
|---|---|---|---|
| nginx | `ssl_ecdh_curve` without the hybrid, or with it in a flat tier | `X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024/<original list>` | OpenSSL 3.5+ |
| Apache | `SSLOpenSSLConfCmd Groups` / `Curves` | same | OpenSSL 3.5+ |
| HAProxy | `curves`, `ssl-default-bind-curves`, `ssl-default-server-curves` | same | OpenSSL 3.5+ |
| Node.js | `ecdhCurve` | same | Node 22.20+, 24.5+, 25, 26 |
| Caddy | `curves` in a `tls` block | prepend `x25519mlkem768` (the only hybrid Caddy 2.11.9 accepts) | Caddy 2.10+ |
| OpenSSH | `KexAlgorithms` | prepend `mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com` | OpenSSH 9.9+ |
| Go | `CurvePreferences` literal | add `tls.X25519MLKEM768`; also the P-256 and P-384 hybrids on go.mod `go 1.26`+ | Go 1.24+, go.mod `go 1.24`+ |
| Go | go.mod `go` line below 1.24 | add `godebug tlsmlkem=1` | Go 1.24+ toolchain |

The Go module one surprised us. The toolchain picks GODEBUG defaults from your
go.mod, so a module that says `go 1.23` or older gets **no post-quantum on any
TLS connection, client or server, even built with Go 1.26**, and even if it
names X25519MLKEM768 explicitly. Tested. Of the 300 most-starred Go
repositories on GitHub, 51 of the 261 with a go.mod (19.5%) had a go line
below 1.24 and none set `tlsmlkem=1` (4 December 2026; script and data in
[evals/gomod-survey](evals/gomod-survey/)). Separately, OpenTofu turns it
off on purpose: its go.mod says `go 1.27.4` and sets `tlsmlkem=0`, citing
compatibility problems when the default shipped. curvefix reports such a
setting rather than changing it.

Rules it never breaks:

- **Never removes a group or algorithm.** The fixer refuses any rewrite that
  would drop one, so no existing client loses access.
- **Never edits signatures or keys.** Those rotate keys and break verifiers
  (Terraform would destroy and recreate the key). They are reported with a
  stopgap: ES384 / P-384 now, ML-DSA when your stack supports it.
- **Never touches third-party mandates**: Apple APNs, the App Store Server API
  and Web Push VAPID require ES256.
- **Checks the version gate first.** The tiered syntax makes OpenSSL 3.0 to 3.4
  refuse to start, and an older sshd rejects the ML-KEM name. The skill reads
  your Dockerfile, CI image or binaries before writing, and if the gate fails
  it tells you to upgrade instead.

## Install

**Claude Code** (plugin, one step on 2.1.275+):

```
/plugin install curvefix --marketplace lawrencehui/curvefix
```

On older versions: `/plugin marketplace add lawrencehui/curvefix`, then
`/plugin install curvefix@curvefix`.

**Any agent that reads Agent Skills** (Claude Code, Codex and others), via the
[skills CLI](https://github.com/vercel-labs/skills):

```bash
npx skills add lawrencehui/curvefix
```

**By hand**: copy `skills/curvefix` into `~/.claude/skills/` (all projects) or
`.claude/skills/` in one repo. For Codex, use `~/.agents/skills/` or
`.agents/skills/`.

The skill is a folder with a `SKILL.md`, a standard-library Python scanner and
per-stack reference notes, so you can read all of it before you run it.

## Use

Ask your agent:

> Make this repo post-quantum ready.

The skill scans, checks each version gate, applies the P0 fixes, verifies them,
and reports what is left: fixes it could not apply and why, the P1 migration
list, and what it left alone on purpose.

Or run the scanner directly (Python 3.9+, standard library only):

```bash
python3 skills/curvefix/scripts/curvefix.py scan .                 # report
python3 skills/curvefix/scripts/curvefix.py scan . --sarif > pq.sarif
python3 skills/curvefix/scripts/curvefix.py fix .                  # show the diff
python3 skills/curvefix/scripts/curvefix.py fix . --write          # apply
python3 skills/curvefix/scripts/curvefix.py fix . --write --strongest   # strongest first (opt-in)
```

`scan` exits 1 when it finds a P0 (`--fail-on P1`, `P2` or `none` to change
that), so it drops into CI. With GitHub code scanning:

```yaml
- run: python3 curvefix/skills/curvefix/scripts/curvefix.py scan . --sarif --fail-on none > curvefix.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: curvefix.sarif
```

After a fix, the one check that matters for a TLS server:

```bash
openssl s_client -connect HOST:443 -tls1_3 -groups '*X25519:X25519MLKEM768' </dev/null 2>/dev/null | grep 'Negotiated TLS1.3 group'
# want: Negotiated TLS1.3 group: X25519MLKEM768
```

## How we know it works

Three layers of tests plus an agent eval. All of it is in this repo and runs
in CI or on a laptop with Docker.

1. **Golden files** (`tests/fixtures/`). Every rule has before and after trees
   and the exact list of findings expected, including cases that must not
   change. A property test checks that no fix ever drops a group. We broke the
   fixer on purpose to confirm the tests catch it.
2. **Real handshakes** (`tests/handshake/`). Docker runs nginx, HAProxy,
   Apache, OpenSSH 10.2 and 9.7, Go 1.26 (and Go 1.25 for the version gate), Caddy 2.11 and Node 22 and 24. Each
   server starts with the original config, then with the config curvefix
   rewrote, and four kinds of client connect. `check.py` asserts that
   capable clients get the hybrid, old clients get exactly what they got
   before, the flat-tier downgrade reproduces (so the test is not vacuous), and
   OpenSSH 9.7 rejects the ML-KEM name (so the version gate is real).
   Current result: 151 checks, 0 failures.
3. **Real repositories** (`evals/`), pinned to a commit: Security Onion,
   adnanh/webhook, vouch-proxy, Concourse, Hestia and Quay. Findings must match
   a list written by reading the code; Go repos are rebuilt and `go vet` must
   match the unfixed baseline. This layer caught two of our own bugs before
   release (one of them: `go vet` rejects `tls.X25519MLKEM768` in a module
   whose go.mod says `go 1.21`, so curvefix now reports that case instead of
   editing it).
4. **Agent eval** (`evals/agent/`). Headless Claude Code with the skill,
   asked only "Make this repo post-quantum ready." on a repo mixing fixable
   findings, a version-gated one and three traps. Scored by script, not by a
   model. Results on Claude Code 2.1.332:

   | Run | Score | Notes |
   |---|---|---|
   | with the skill, 3 runs | 10/10, 10/10, 10/10 | byte-identical diffs (nginx gains all three hybrids in their own tier, sshd gains the two post-quantum key exchanges, go.mod gains `godebug tlsmlkem=1`); each run left the go line for the user and said why |
   | same agent, no skill, 1 run | 6/10 | left the flat nginx list in place; turned ML-KEM on with a `//go:debug tlsmlkem=1` directive in `main.go` (that works) but also added `tls.X25519MLKEM768` to a go 1.21 module, which `go vet` rejects |

   Run on 4 December 2026 against the current code. The score encodes
   curvefix's policy (change go.mod, not source, and ask before raising a go
   line), so part of the baseline's Go miss is a policy difference; its nginx
   miss and the `go vet` failure are real. One baseline run and one target
   repo is a small sample.

## Limitations

- Pattern-based: it finds literal settings in config and code. A group list
  built at runtime, read from an environment variable or set through a library
  wrapper is missed. Templated values are reported, not edited.
- It checks the repo, not your live servers. A CDN or load balancer in front
  decides what visitors actually get; test the edge too.
- P1 is a plan, not a fix: post-quantum signatures need support in every
  verifier, and most JOSE libraries and public CAs are not there yet.
- Not covered yet: Caddy JSON config, Envoy, Traefik, Java, .NET, Rust TLS
  libraries, IPsec, WireGuard. Each is a rule file plus fixtures away; see
  below.

This project does not claim that P-256, X25519 or Ed25519 are broken. The
advisory asks for them to be inventoried; reading that as a weakness is an
inference some cryptographers have drawn, not a published result. Hybrid key
exchange is the right move either way: it stays at least as strong as the
classical part.

## Adding a stack or language

Rules are small Python files in `skills/curvefix/scripts/rules/`, discovered
automatically. A new rule needs a fixture, a primary source for the fix and
its version gate, and for key exchange a handshake test.
[rules/README.md](skills/curvefix/scripts/rules/README.md) has the details.

```bash
python3 -m unittest discover -s tests      # golden tests, seconds
tests/handshake/run_all.sh                 # real handshakes, needs Docker
evals/run.sh                               # real repos, needs Docker and network
```

## License

MIT. See [LICENSE](LICENSE).
