# OpenSSH

- `mlkem768x25519-sha256` arrived in 9.9 and is the default from 10.0.
  `sntrup761x25519-sha512@openssh.com` exists since 8.5 and was the default in
  9.0 to 9.9. Source: [release notes](https://www.openssh.com/releasenotes.html).
- `KexAlgorithms` with a plain list, or a `+`/`^` list, is validated at parse
  time: one unknown name is fatal and sshd will not start. A `-` list is not
  validated. Source: [servconf.c](https://github.com/openssh/openssh-portable/blob/master/servconf.c).
- On the server the order does not matter (the client chooses); in
  `ssh_config` it is the client's preference, so prepending matters.
- OpenSSH 10.1+ clients warn when a connection is not post-quantum.
- A third hybrid, `mlkem768nistp256-sha256` (ML-KEM-768 with NIST P-256),
  first appears in 10.5 (`kex.h` at tag V_10_5_P1; absent at V_10_4_P1) and is
  not in OpenSSH's own default list (`myproposal.h`, `KEX_SERVER_KEX`, checked
  4 December 2026 at V_10_6_P2). curvefix does not add it: it is not
  OpenSSH's default, and naming it makes any sshd from 9.9 to 10.4 refuse to
  start. All three SSH hybrids use ML-KEM-768 (or sntrup761), so there is no
  stronger tier to order by and `--strongest` does not change SSH lists.

## Fix

The fix needs the OpenSSH version the config runs on (`fix --openssh X.Y`,
from `sshd -V` or `ssh -V`; `OpenSSH_9.6p1` is accepted as written), since a
plain list with one unknown name stops sshd:

| OpenSSH | Prepended to a plain list |
|---|---|
| 9.9+ | `mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com` |
| 8.5 to 9.8 | `sntrup761x25519-sha512@openssh.com` |
| older | nothing; reported, the fix is an upgrade |

Without `--openssh` the finding is reported and nothing is changed. A `-` list
that removes the post-quantum names is reported (P0) for a human, since
someone removed them on purpose. `+` and `^` lists keep the default, which is
post-quantum, and are left alone.

A value that is not a literal list of algorithm names (a template such as
`{{ var }}` or `${VAR}`, a Nix `lib.mkOption`, `null`) is skipped. In `.nix`
files a literal `KexAlgorithms = [ "a" "b" ];` without a post-quantum name is
reported but not edited: the right names depend on the pinned OpenSSH package.

## Gate and verify

- Tested: naming `mlkem768x25519-sha256` on OpenSSH 9.7 fails `sshd -t`,
  which is why the fix needs `--openssh`. On 10.2 the fixed config passes and a default client
  negotiates `mlkem768x25519-sha256` while a curve25519-only client still
  connects.
- `sshd -t -f /etc/ssh/sshd_config`, keep a session open, reload, then
  `ssh -vv HOST true 2>&1 | grep 'kex: algorithm'`.
