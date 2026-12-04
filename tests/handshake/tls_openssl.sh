#!/bin/sh
# Runs inside alpine:3.23 (OpenSSL 3.5). For nginx, HAProxy and Apache:
# start the server with each config variant, connect with seven clients,
# print "stack variant client negotiated_group".
#
# Variants:
#   before   classical list, as found in real repos
#   flat     the common guide snippet: hybrid in the same tier as X25519
#   fixed    `before` after `curvefix fix --write`
#   fixflat  `flat` after `curvefix fix --write`
# Clients:
#   pqfirst      sends hybrid + X25519 key shares (like OpenSSL 3.5's default client)
#   x25519first  supports the hybrid but predicts only an X25519 share
#   classical    X25519 only, no hybrid support (old client)
#   p256only     P-256 only (old client)
#   p384capable  classical, sends an X25519 share, also supports P-384
#   gohybrids    offers all three hybrids, shares X25519MLKEM768 and X25519 (like Go 1.26)
#   p256hybrid   supports only the P-256 hybrid and P-256 (a client without X25519)
set -eu
apk add -q nginx haproxy apache2 apache2-ssl openssl python3 >/dev/null 2>&1

W=/work; mkdir -p $W; cd $W
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -subj /CN=localhost -keyout key.pem -out cert.pem >/dev/null 2>&1
cat cert.pem key.pem > both.pem

BEFORE="X25519:prime256v1:secp384r1"
FLAT="X25519MLKEM768:X25519:prime256v1:secp384r1"

client() { # $1 port $2 groups
  out=$(echo | timeout 5 openssl s_client -connect 127.0.0.1:$1 -groups "$2" -tls1_3 2>&1 || true)
  g=$(echo "$out" | sed -n 's/^Negotiated TLS1.3 group: //p' | head -1)
  [ -n "$g" ] || g=$(echo "$out" | sed -n 's/^Peer Temp Key: ECDH, \([^,]*\).*/\1/p;s/^Peer Temp Key: \([A-Za-z0-9]*\),.*/\1/p' | head -1)
  [ -n "$g" ] || g=FAIL
  echo "$g"
}

probe() { # $1 stack $2 variant $3 port
  echo "$1 $2 pqfirst $(client $3 '*X25519MLKEM768:*X25519')"
  echo "$1 $2 x25519first $(client $3 '*X25519:X25519MLKEM768')"
  echo "$1 $2 classical $(client $3 'X25519')"
  echo "$1 $2 p256only $(client $3 'P-256')"
  echo "$1 $2 p384capable $(client $3 '*X25519:P-256:P-384')"
  echo "$1 $2 gohybrids $(client $3 '*X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:*X25519')"
  echo "$1 $2 p256hybrid $(client $3 '*SecP256r1MLKEM768:P-256')"
}

fixit() { # $1 dir, $2 optional extra flag: run the real engine on it
  python3 /cf/skills/curvefix/scripts/curvefix.py fix "$1" --write ${2:-} >/dev/null
}
variant() { # $1 before|flat $2 raw|fixed|strong -> result name
  case "$2" in raw) echo $1;; fixed) [ $1 = before ] && echo fixed || echo fixflat;;
    strong) [ $1 = before ] && echo strongest || echo strongflat;; esac
}

# ---- nginx --------------------------------------------------------------
for v in before flat; do
  [ $v = before ] && L=$BEFORE || L=$FLAT
  for stage in raw fixed strong; do
    d=$W/nginx-$v-$stage; mkdir -p $d
    cat > $d/nginx.conf <<EOF
pid $d/nginx.pid; error_log $d/err.log; daemon on;
events {}
http { access_log off; server {
  listen 127.0.0.1:9443 ssl; ssl_certificate $W/cert.pem; ssl_certificate_key $W/key.pem;
  ssl_protocols TLSv1.3;
  ssl_ecdh_curve $L;
} }
EOF
    [ $stage = fixed ] && fixit $d
    [ $stage = strong ] && fixit $d --strongest
    name=$(variant $v $stage)
    nginx -t -c $d/nginx.conf >/dev/null 2>&1 || { echo "nginx $name config FAIL"; continue; }
    echo "nginx $name config $(grep ssl_ecdh_curve $d/nginx.conf | tr -s ' ')" >&2
    nginx -c $d/nginx.conf; sleep 0.5
    probe nginx $name 9443
    nginx -c $d/nginx.conf -s stop; sleep 0.5
  done
done

# ---- HAProxy ------------------------------------------------------------
for v in before flat; do
  [ $v = before ] && L=$BEFORE || L=$FLAT
  for stage in raw fixed strong; do
    d=$W/haproxy-$v-$stage; mkdir -p $d
    cat > $d/haproxy.cfg <<EOF
global
    ssl-default-bind-curves $L
defaults
    mode http
    timeout client 5s
    timeout server 5s
    timeout connect 5s
frontend f
    bind 127.0.0.1:9444 ssl crt $W/both.pem ssl-min-ver TLSv1.3
    http-request return status 200
EOF
    [ $stage = fixed ] && fixit $d
    [ $stage = strong ] && fixit $d --strongest
    name=$(variant $v $stage)
    haproxy -c -f $d/haproxy.cfg >/dev/null 2>&1 || { echo "haproxy $name config FAIL"; continue; }
    haproxy -D -p $d/pid -f $d/haproxy.cfg; sleep 0.5
    probe haproxy $name 9444
    kill "$(cat $d/pid)"; sleep 0.5
  done
done

# ---- Apache httpd -------------------------------------------------------
for v in before flat; do
  [ $v = before ] && L=$BEFORE || L=$FLAT
  for stage in raw fixed strong; do
    d=$W/apache-$v-$stage; mkdir -p $d/logs
    cat > $d/httpd.conf <<EOF
ServerRoot /usr
ServerName localhost
PidFile $d/httpd.pid
ErrorLog $d/logs/error.log
LoadModule mpm_event_module /usr/lib/apache2/mod_mpm_event.so
LoadModule authz_core_module /usr/lib/apache2/mod_authz_core.so
LoadModule unixd_module /usr/lib/apache2/mod_unixd.so
LoadModule ssl_module /usr/lib/apache2/mod_ssl.so
LoadModule socache_shmcb_module /usr/lib/apache2/mod_socache_shmcb.so
User apache
Group apache
Listen 127.0.0.1:9445
SSLSessionCache none
<VirtualHost 127.0.0.1:9445>
    SSLEngine on
    SSLProtocol TLSv1.3
    SSLCertificateFile $W/cert.pem
    SSLCertificateKeyFile $W/key.pem
    SSLOpenSSLConfCmd Groups $L
</VirtualHost>
EOF
    [ $stage = fixed ] && fixit $d
    [ $stage = strong ] && fixit $d --strongest
    name=$(variant $v $stage)
    httpd -f $d/httpd.conf -k start 2>$d/start.err || { echo "apache $name config FAIL $(head -c 200 $d/start.err)"; continue; }
    sleep 1
    probe apache $name 9445
    httpd -f $d/httpd.conf -k stop; sleep 1
  done
done
