# OpenSSL group lists and why the hybrid needs its own tier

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

## Tested

`tests/handshake/tls_openssl.sh` runs nginx, HAProxy and Apache on Alpine 3.23
(OpenSSL 3.5.10) with four clients. Flat list: the X25519-first client gets
X25519. Tiered list from `curvefix fix`: it gets X25519MLKEM768. X25519-only
and P-256-only clients negotiate the same group before and after.

## Older OpenSSL

- 3.0 to 3.2: `/` is not a separator, so `X25519MLKEM768/X25519` is one unknown
  name and the whole call fails: the server will not start.
- 3.3 and 3.4: same, and `?X25519MLKEM768/X25519` would silently drop X25519 as
  well. Neither version has ML-KEM without an extra provider.
- Fix on these versions: upgrade the library. There is no config-only fix.
