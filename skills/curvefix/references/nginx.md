# nginx

- Directive: `ssl_ecdh_curve` in `http`, `server`, and the same directive in
  the `stream` and `mail` modules. Default `auto`.
- `auto` calls nothing, so OpenSSL's default list applies; on OpenSSL 3.5+ that
  already leads with X25519MLKEM768. Leave `auto` alone.
- Any other value goes verbatim to `SSL_CTX_set1_curves_list`; a failure is an
  `emerg` error and the config does not load.
  Source: [ngx_event_openssl.c](https://github.com/nginx/nginx/blob/master/src/event/ngx_event_openssl.c) (`ngx_ssl_ecdh_curve`),
  [docs](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve).
- The directive takes one argument: quote it if it ever contains spaces.

## Fix

`ssl_ecdh_curve X25519:secp384r1;` becomes `ssl_ecdh_curve *X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024/*X25519:secp384r1;`.
Alternatively delete the line to return to `auto`, if nothing else depends on
the restricted list.

## Gate and verify

- `nginx -V 2>&1 | grep -i openssl` must show OpenSSL 3.5+ for both "built
  with" and "running with". As of December 2026 the system OpenSSL is 3.5.x on
  Debian 13 and Ubuntu 26.04, 3.0.13 on Ubuntu 24.04 (packages.debian.org,
  packages.ubuntu.com). Alpine 3.23's nginx runs on OpenSSL 3.5.10 (tested).
- `nginx -t`, reload, then the `s_client -groups '*X25519:X25519MLKEM768'` check.
- Behind a CDN or load balancer, visitors handshake with the front end: test
  the origin directly and fix the front end separately.
