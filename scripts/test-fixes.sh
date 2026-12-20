#!/usr/bin/env bash
# Tries the server guides on real servers: it takes the settings from each
# guide, starts the server on this machine only, connects and looks at the key
# exchange. A current server has good defaults, so each test also has a check
# that fails when the settings of the guide have no effect. It is for a throwaway container or virtual machine with nginx,
# Apache, OpenSSH and OpenSSL 3.5 or newer.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
cleanup() {
  for file in "$work"/*.pid; do
    if [ -s "$file" ]; then kill "$(cat "$file")" 2> /dev/null || true; fi
  done
}
trap cleanup EXIT

# The first block of settings under "Change".
settings() { awk '/^## /{part=$0} part=="## Change" && /^```/{if (inside) exit; inside=1; next} inside' "fixes/$1.md"; }
fail() { echo "FAILED: $*" >&2; exit 1; }
for guide in nginx apache openssh; do
  [ -n "$(settings "$guide")" ] || fail "no settings in the guide for $guide"
done
wait_for() {
  for _ in $(seq 50); do
    if (exec 3<> "/dev/tcp/127.0.0.1/$1") 2> /dev/null; then return; fi
    sleep 0.1
  done
  fail "nothing answers on port $1"
}
tls_test() { # name, port
  wait_for "$2"
  openssl s_client -connect "127.0.0.1:$2" < /dev/null > "$work/$1.new" 2>&1 || true
  grep -q "X25519MLKEM768" "$work/$1.new" || fail "$1: no post quantum key exchange"
  openssl s_client -connect "127.0.0.1:$2" -groups X25519 < /dev/null > "$work/$1.old" 2>&1 || true
  grep -q "Cipher is TLS_" "$work/$1.old" || fail "$1: a client with only X25519 cannot connect"
  # OpenSSL has secp521r1 in its own list, and the guides leave it out.
  if openssl s_client -connect "127.0.0.1:$2" -groups secp521r1 < /dev/null > "$work/$1.other" 2>&1; then fail "$1 does not use the list of the guide"; fi
  # The servers here allow weak ciphers, so only the setting of the guide stops TLS 1.1.
  if openssl s_client -connect "127.0.0.1:$2" -tls1_1 -cipher 'ALL:@SECLEVEL=0' < /dev/null > "$work/$1.tls11" 2>&1; then fail "$1 takes TLS 1.1"; fi
  echo "$1: X25519MLKEM768 is agreed, X25519 still works, secp521r1 and TLS 1.1 are refused"
}

openssl version
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$work/key.pem" -out "$work/cert.pem" -subj /CN=localhost -days 2 2> /dev/null

nginx -v
cat > "$work/nginx.conf" << CONF
pid $work/nginx.pid;
error_log $work/nginx.log;
events {}
http {
  access_log off;
  server {
    listen 127.0.0.1:18443 ssl;
    ssl_certificate $work/cert.pem;
    ssl_certificate_key $work/key.pem;
    ssl_ciphers ALL:@SECLEVEL=0;
    $(settings nginx)
  }
}
CONF
nginx -t -c "$work/nginx.conf"
nginx -c "$work/nginx.conf"
tls_test nginx 18443

apache2 -v
cat > "$work/apache.conf" << CONF
ServerRoot /usr/lib/apache2
ServerName localhost
PidFile $work/apache.pid
ErrorLog $work/apache.log
LoadModule mpm_event_module modules/mod_mpm_event.so
LoadModule authz_core_module modules/mod_authz_core.so
LoadModule ssl_module modules/mod_ssl.so
Listen 127.0.0.1:18444
$(settings apache)
<VirtualHost 127.0.0.1:18444>
  SSLEngine on
  SSLCertificateFile $work/cert.pem
  SSLCertificateKeyFile $work/key.pem
  SSLCipherSuite ALL:@SECLEVEL=0
</VirtualHost>
CONF
apache2 -t -f "$work/apache.conf"
apache2 -f "$work/apache.conf"
tls_test apache 18444

ssh -V
mkdir -p /run/sshd
ssh-keygen -q -t ed25519 -N "" -f "$work/host"
cat > "$work/sshd_config" << CONF
ListenAddress 127.0.0.1
Port 18022
HostKey $work/host
PidFile $work/sshd.pid
$(settings openssh)
CONF
/usr/sbin/sshd -t -f "$work/sshd_config"
/usr/sbin/sshd -f "$work/sshd_config"
wait_for 18022
agreed() {
  ssh -v -p 18022 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -F /dev/null "$@" 127.0.0.1 true 2>&1 |
    sed -n 's/.*kex: algorithm: //p'
}
[ "$(agreed)" = mlkem768x25519-sha256 ] || fail "openssh: no post quantum key exchange"
case "$(agreed -o KexAlgorithms=diffie-hellman-group14-sha1)" in
  diffie*) fail "openssh takes a SHA-1 key exchange" ;;
esac
case "$(agreed -o KexAlgorithms=ecdh-sha2-nistp256)" in # A default of OpenSSH that the guide leaves out.
  ecdh*) fail "openssh does not use the list of the guide" ;;
esac
echo "openssh: mlkem768x25519-sha256 is agreed, the SHA-1 key exchange is refused"
