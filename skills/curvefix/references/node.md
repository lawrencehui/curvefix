# Node.js

- `ecdhCurve` (tls.createServer, tls.connect, https) defaults to `'auto'`,
  which leaves OpenSSL's default list in place. Any other value goes to
  `SSL_CTX_set1_curves_list`; an invalid one throws `Failed to set ECDH curve`.
  Source: [tls docs](https://nodejs.org/api/tls.html#tlscreatesecurecontextoptions),
  [crypto_context.cc](https://github.com/nodejs/node/blob/main/src/crypto/crypto_context.cc).

## Fix

`ecdhCurve: "P-256:P-384"` becomes `ecdhCurve: "*X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024/*P-256:P-384"`,
or remove the option to return to `'auto'`.

## Gate

Bundled OpenSSL 3.5 arrived in Node 22.20.0, 24.5.0, 25.0.0 and 26.0.0
(per each release's `deps/openssl` version). Distro builds linked to a system
OpenSSL can differ: check `node -p process.versions.openssl`. Tested on
node:22-alpine and node:24-alpine (OpenSSL 3.5.9).
