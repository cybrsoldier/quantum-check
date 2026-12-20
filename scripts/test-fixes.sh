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
  local file
  for file in "$work"/*.pid; do
    if [ -s "$file" ]; then kill "$(cat "$file")" 2> /dev/null || true; fi
  done
  rm -rf "$work"
}
trap cleanup EXIT

# A block of settings under "Change": guide, number.
settings() {
  awk -v want="$2" '/^## /{part=$0} part=="## Change" && /^```/{inside=!inside; if (inside) number++; next} inside && number==want' "fixes/$1.md"
}
fail() { echo "FAILED: $*" >&2; exit 1; }
for block in "nginx 1" "nginx 2" "apache 1" "apache 2" "openssh 1"; do
  [ -n "$(settings "${block% *}" "${block#* }")" ] || fail "no settings in the guide for $block"
done
wait_for() {
  for _ in $(seq 50); do
    if (exec 3<> "/dev/tcp/127.0.0.1/$1") 2> /dev/null; then return; fi
    sleep 0.1
  done
  fail "nothing answers on port $1"
}
connect() { timeout 20 openssl s_client -connect "127.0.0.1:$1" "${@:2}" < /dev/null 2>&1; }
tls_test() { # name, port, and "list" when the guide sets one
  wait_for "$2"
  connect "$2" > "$work/$1.new" || true
  grep -q "X25519MLKEM768" "$work/$1.new" || fail "$1: no post quantum key exchange"
  connect "$2" -groups X25519 > "$work/$1.old" || true
  grep -q "Cipher is TLS_" "$work/$1.old" || fail "$1: a client with only X25519 cannot connect"
  # The servers here allow weak ciphers, so only the setting of the guide stops TLS 1.1.
  if connect "$2" -tls1_1 -cipher 'ALL:@SECLEVEL=0' > "$work/$1.tls11"; then fail "$1 takes TLS 1.1"; fi
  # OpenSSL has secp521r1 in its own list, and the one in the guides does not.
  if [ "${3:-}" = list ] && connect "$2" -groups secp521r1 > "$work/$1.other"; then fail "$1 does not use the list of the guide"; fi
  echo "$1: X25519MLKEM768 is agreed, X25519 still works, TLS 1.1 is refused${3:+, the list counts}"
}

openssl version
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$work/key.pem" -out "$work/cert.pem" -subj /CN=localhost -days 2 2> /dev/null

nginx -v
nginx_settings() { # name, port, settings
  cat > "$work/$1.conf" << CONF
pid $work/$1.pid;
error_log $work/$1.log;
events {}
http {
  access_log off;
  $3
  server {
    listen 127.0.0.1:$2 ssl;
    ssl_certificate $work/cert.pem;
    ssl_certificate_key $work/key.pem;
    ssl_ciphers ALL:@SECLEVEL=0;
  }
}
CONF
  nginx -t -c "$work/$1.conf"
  nginx -c "$work/$1.conf"
}
nginx_settings nginx 18443 "$(settings nginx 1)"
nginx_settings nginx-list 18444 "$(settings nginx 1)
$(settings nginx 2)"
tls_test nginx 18443
tls_test nginx-list 18444 list

apache2 -v
apache_settings() { # name, port, settings
  cat > "$work/$1.conf" << CONF
ServerRoot /usr/lib/apache2
ServerName localhost
User www-data
Group www-data
PidFile $work/$1.pid
ErrorLog $work/$1.log
LoadModule mpm_event_module modules/mod_mpm_event.so
LoadModule authz_core_module modules/mod_authz_core.so
LoadModule ssl_module modules/mod_ssl.so
Listen 127.0.0.1:$2
$3
<VirtualHost 127.0.0.1:$2>
  SSLEngine on
  SSLCertificateFile $work/cert.pem
  SSLCertificateKeyFile $work/key.pem
  SSLCipherSuite ALL:@SECLEVEL=0
</VirtualHost>
CONF
  apache2 -t -f "$work/$1.conf"
  apache2 -f "$work/$1.conf"
}
apache_settings apache 18445 "$(settings apache 1)"
apache_settings apache-list 18446 "$(settings apache 1)
$(settings apache 2)"
tls_test apache 18445
tls_test apache-list 18446 list

ssh -V
mkdir -p /run/sshd
ssh-keygen -q -t ed25519 -N "" -f "$work/host"
cat > "$work/sshd_config" << CONF
ListenAddress 127.0.0.1
Port 18022
HostKey $work/host
PidFile $work/sshd.pid
$(settings openssh 1)
CONF
/usr/sbin/sshd -t -f "$work/sshd_config"
/usr/sbin/sshd -f "$work/sshd_config"
wait_for 18022
agreed() {
  ssh -v -p 18022 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -F /dev/null "$@" 127.0.0.1 true 2>&1 |
    tr -d '\r' | sed -n 's/.*kex: algorithm: //p'
}
got=$(agreed) || true
[ "$got" = mlkem768x25519-sha256 ] || fail "openssh: the key exchange is ${got:-missing}"
case "$(agreed -o KexAlgorithms=diffie-hellman-group14-sha1)" in
  diffie*) fail "openssh takes a SHA-1 key exchange" ;;
esac
case "$(agreed -o KexAlgorithms=ecdh-sha2-nistp256)" in # A default of OpenSSH that the guide leaves out.
  ecdh*) fail "openssh does not use the list of the guide" ;;
esac
echo "openssh: mlkem768x25519-sha256 is agreed, the SHA-1 key exchange is refused"
