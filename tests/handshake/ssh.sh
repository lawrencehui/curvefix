#!/bin/sh
# Runs inside alpine (pass the tag in $ALPINE for the log). Starts sshd with a
# classical KexAlgorithms line, then with the curvefix-fixed one, and records
# which key exchange a default client and a classical-only client negotiate.
# The fix is told the image's OpenSSH version (--openssh), as the skill tells
# the agent to do, so the fixed config must PASS sshd -t on every version:
# 9.9+ gets mlkem768x25519-sha256, 8.5 to 9.8 gets sntrup761 only.
set -eu
apk add -q openssh-server openssh-client python3 >/dev/null 2>&1
V=$(ssh -V 2>&1 | sed 's/,.*//')
ssh-keygen -A >/dev/null
W=/work; mkdir -p $W/raw $W/fixed
for d in raw fixed; do
  cat > $W/$d/sshd_config <<EOF
Port 2222
ListenAddress 127.0.0.1
HostKey /etc/ssh/ssh_host_ed25519_key
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512
PasswordAuthentication no
EOF
done
python3 /cf/skills/curvefix/scripts/curvefix.py fix $W/fixed --write --openssh "$(ssh -V 2>&1)" >/dev/null
echo "ssh fixed-config $(grep KexAlgorithms $W/fixed/sshd_config)" >&2

kex() { # $1 extra client options
  ssh -vv -p 2222 -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null $1 nobody@127.0.0.1 true 2>&1 \
    | sed -n 's/.*kex: algorithm: //p' | head -1
}

for d in raw fixed; do
  name=before; [ $d = fixed ] && name=fixed
  if ! /usr/sbin/sshd -t -f $W/$d/sshd_config 2>$W/$d/t.err; then
    echo "ssh $name sshd-t FAIL($V)"; continue
  fi
  /usr/sbin/sshd -f $W/$d/sshd_config; sleep 0.5
  g=$(kex ""); echo "ssh $name default-client ${g:-FAIL}"
  g=$(kex "-o KexAlgorithms=curve25519-sha256"); echo "ssh $name classical-client ${g:-FAIL}"
  pkill -f "sshd -f $W/$d/sshd_config" || true; sleep 0.5
done
