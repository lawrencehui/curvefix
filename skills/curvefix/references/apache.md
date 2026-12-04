# Apache httpd (mod_ssl)

- No dedicated directive: use `SSLOpenSSLConfCmd Groups <list>` (or the older
  name `Curves`). Both reach `SSL_CTX_set1_groups_list` via `SSL_CONF_cmd`; a
  failure is fatal at startup.
  Source: [mod_ssl docs](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslopensslconfcmd),
  [ssl_engine_init.c](https://github.com/apache/httpd/blob/trunk/modules/ssl/ssl_engine_init.c),
  [SSL_CONF_cmd.pod](https://github.com/openssl/openssl/blob/openssl-3.5/doc/man3/SSL_CONF_cmd.pod).

## Fix

`SSLOpenSSLConfCmd Groups X25519:prime256v1` becomes
`SSLOpenSSLConfCmd Groups *X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024/*X25519:prime256v1`.

## Gotchas

- `apachectl configtest` does not apply OpenSSL settings; a bad group list
  only fails on start. Restart and check the error log.
- If the certificate file contains an `EC PARAMETERS` block, mod_ssl
  restricts the groups to that one curve. Remove the block or set
  `SSLOpenSSLConfCmd Groups` explicitly.
- Gate: `httpd -V` and the linked OpenSSL must be 3.5+.
