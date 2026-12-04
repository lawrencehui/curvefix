# OpenSSL group lists and why the hybrids need their own tier

Applies to anything that passes a string to `SSL_CTX_set1_groups_list` or its
synonym `SSL_CTX_set1_curves_list`: nginx, Apache, HAProxy, Node.js.

## Syntax (OpenSSL 3.5+)

- `:` separates groups inside a tier (OpenSSL calls it a tuple), `/` separates tiers.
- Prefixes: `*` send a key share (client side only), `?` ignore if unknown
  (3.3+), `-` remove.
- `DEFAULT` is the built-in list. In 3.5 it is
  `?*X25519MLKEM768 / ?*X25519:?secp256r1 / ?X448:?secp384r1:?secp521r1 / ?ffdhe2048:?ffdhe3072`.
- Source: [SSL_CTX_set1_curves.pod](https://github.com/openssl/openssl/blob/openssl-3.5/doc/man3/SSL_CTX_set1_curves.pod),
  [ssl/t1_lib.c](https://github.com/openssl/openssl/blob/openssl-3.5/ssl/t1_lib.c) (`TLS_DEFAULT_GROUP_LIST`).

## How a TLS 1.3 server picks a group

From the man page (default, client preference): for each server tier in
order, if the client sent a key share for any group in this tier, use it
(ServerHello). Otherwise, if the client supports any group in this tier, ask
it to retry with that group (HelloRetryRequest). Otherwise try the next tier.

So with `X25519MLKEM768:X25519:prime256v1` (one tier), a client that supports
the hybrid but only sent an X25519 key share gets X25519: there is a matching
share in the first tier, so no retry is ever requested. With
`X25519MLKEM768/X25519:prime256v1` the first tier holds only the hybrid, the
client supports it, so the server asks for a retry and the connection ends on
X25519MLKEM768.

Who sends only an X25519 share? Any client configured to predict `X25519`
first, as the test client here is (`-groups '*X25519:X25519MLKEM768'`). We
have not identified a widely used client that does this by default. A client
that sends a hybrid share, as OpenSSL 3.5's default does, is unaffected either
way.

## What curvefix writes

Default (`curvefix fix`): all three hybrids OpenSSL 3.5 ships in one first
tier, then the original list exactly as it was:

    X25519:prime256v1:secp384r1
    -> *X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024/*X25519:prime256v1:secp384r1

Clients without post-quantum support negotiate exactly what they did before,
with no extra round trip.

The `*` marks the key shares a client sends; OpenSSL servers ignore it and
clients ignore the `/` tiers (`SSL_CTX_set1_groups_list(3)`, OpenSSL 3.5+).
curvefix marks `X25519MLKEM768` and the group the list shared before (the
leftmost one when the list had no `*`), unless the list already marks four,
OpenSSL's maximum. The same line is then right on a client (HAProxy
`ssl-default-server-curves`, `server ... curves`, a Node `tls.connect`), which
the scanner cannot always tell from a server. Tested with OpenSSL 4.1 on both
sides: as a server it negotiates the same groups as the unmarked list; as a
client it reaches a classical X25519 server in one ClientHello, where the
unmarked list needed two. A client that supports only the P-256 hybrid (no
X25519) also gets post-quantum.

Opt-in (`curvefix fix --strongest`): one tier per security strength,
strongest first:

    X25519:prime256v1:secp384r1
    -> SecP384r1MLKEM1024/X25519MLKEM768:SecP256r1MLKEM768/secp384r1/X25519:prime256v1

Strengths: ML-KEM-1024 is category 5 and ML-KEM-768 category 3
([FIPS 203](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.203.pdf));
P-256 128, P-384 192, P-521 256 bits, and finite-field groups 2048: 112,
3072: 128, 7680: 192 bits
([SP 800-57 Part 1 Rev 5](https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-57pt1r5.pdf),
Table 2); X25519 ~128 and X448 ~224 ([RFC 7748](https://www.rfc-editor.org/rfc/rfc7748)).
A group with no listed strength goes in a last tier in its original order. A
list containing a `-` (remove) entry keeps the default ordering, since moving
entries could change what the `-` removes.

The cost, measured: a client that supports a stronger group than the one it
predicted gets a HelloRetryRequest (one extra round trip) and the stronger
group. A classical client that sends an X25519 share and also supports P-384
moves from X25519 to secp384r1. That is the point of the mode, and it is why
it is not the default: curvefix's default promise is that clients without
post-quantum see no change. OpenSSL's own `DEFAULT` puts the X25519/P-256 tier
before the P-384 tier.

## Tested

`tests/handshake/tls_openssl.sh` runs nginx, HAProxy and Apache on Alpine 3.23
(OpenSSL 3.5.10) with seven clients, for the original list, the default fix
and `--strongest`:

| Client | Original | Default fix | --strongest |
|---|---|---|---|
| Sends hybrid and X25519 shares | X25519 | X25519MLKEM768 | X25519MLKEM768 |
| Supports hybrid, sends only an X25519 share | X25519 | X25519MLKEM768 | X25519MLKEM768 |
| X25519 only | X25519 | X25519 | X25519 |
| P-256 only | P-256 | P-256 | P-256 |
| Classical, X25519 share, also supports P-384 | X25519 | X25519 | secp384r1 (retry) |
| Offers all three hybrids (like Go 1.26) | X25519 | X25519MLKEM768 | SecP384r1MLKEM1024 (retry) |
| Supports only the P-256 hybrid and P-256 | P-256 | SecP256r1MLKEM768 | SecP256r1MLKEM768 |

With the flat list `X25519MLKEM768:X25519:...`, the X25519-first client gets
X25519. Node 22 and 24 were checked the same way for the default fix. The
"(retry)" marks come from a separate run against `openssl s_server` on the same
OpenSSL 3.5.10 that counted ServerHello messages (two means a
HelloRetryRequest); the server harness records only the negotiated group.

## Older OpenSSL

- 3.0 to 3.2: `/` is not a separator, so `X25519MLKEM768/X25519` is one unknown
  name and the whole call fails: the server will not start.
- 3.3 and 3.4: same, and `?X25519MLKEM768/X25519` would silently drop X25519 as
  well. Neither version has ML-KEM without an extra provider.
- Fix on these versions: upgrade the library. There is no config-only fix.
