#!/bin/zsh
# Server certificates are judged by macOS, through the real handshake: bwcui
# logs in to local TLS servers whose self-signed certificates macOS does not
# trust, over TLS 1.3 (ECDSA) and TLS 1.2 (RSA; Zig's TLS 1.2 client offers
# no ECDSA suites), and must fail with macOS's own reason; the login window
# (headless harness, typed into) must show it. No network, no account. The trusted path (the home CA in the System keychain) is what
# tests/e2e.sh and tests/gui-e2e.sh use; src/trust.zig's unit tests cover a
# public chain, a wrong host name and an expired leaf.
set -euo pipefail
root=${0:A:h:h}
tmp=$root/tmp/tls-trust; rm -rf $tmp; mkdir -p $tmp/home
(cd $root && zig build && zig build cli -Doptimize=ReleaseSafe)
cui=$root/zig-out/bin/bwcui
harness=$root/zig-out/bin/bwcui-harness
pass=0; fail=0
ok()  { pass=$((pass+1)); print -- "ok   $1" }
bad() { fail=$((fail+1)); print -- "FAIL $1"; [[ -n ${2:-} ]] && print -- "$2" }

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $tmp/ec.key -out $tmp/ec.pem \
  -subj /CN=localhost -days 2 -addext subjectAltName=DNS:localhost 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -keyout $tmp/rsa.key -out $tmp/rsa.pem \
  -subj /CN=localhost -days 2 -addext subjectAltName=DNS:localhost 2>/dev/null

srv=""
trap '[[ -n $srv ]] && kill $srv 2>/dev/null; true' EXIT
case_() { # name, s_server args...
  local name=$1; shift
  local port=$(( 20000 + RANDOM % 20000 ))
  openssl s_server -accept $port "$@" -www -quiet >$tmp/server.log 2>&1 &
  srv=$!
  local i; for i in {1..50}; do nc -z 127.0.0.1 $port 2>/dev/null && break; sleep 0.1; done
  # a client that skipped the check would talk HTTP to s_server and could
  # wait forever: give it 20 s
  env -i HOME=$HOME PATH=$PATH BWCUI_HOME=$tmp/home BWCUI_PASSWORD=unused \
    $cui login https://localhost:$port nobody@example.invalid >$tmp/out 2>&1 &
  local cpid=$! rc=0
  ( sleep 20; kill $cpid 2>/dev/null ) &
  local wd=$!
  wait $cpid || rc=$?
  kill $wd 2>/dev/null || true
  local out=$(<$tmp/out)
  if (( rc == 0 )); then bad "$name: login succeeded" "$out"
  elif [[ $out == *CertificateNotTrusted* && $out == *"not trusted"* ]]; then ok "$name: rejected with macOS's reason ($out)"
  else bad "$name: wrong failure (exit $rc)" "$out"; fi
  # the same through the window: the login screen shows macOS's reason
  rm -rf $tmp/gui; mkdir -p $tmp/gui
  print -n unused | env -i HOME=$HOME PATH=$PATH BWCUI_HOME=$tmp/gui HARNESS_SERVER=https://localhost:$port \
    $harness login-error $tmp/gui >$tmp/gui.log 2>&1 || true
  local said=$(rg -o 'login screen says: .*' $tmp/gui.log || true)
  if [[ $said == *"Secure connection failed:"*"not trusted"* ]]; then ok "$name, login window: ${said#login screen says: }"
  else bad "$name, login window" "$(tail -5 $tmp/gui.log)"; fi
  kill $srv 2>/dev/null; wait $srv 2>/dev/null || true; srv=""
}
case_ "TLS 1.3, self-signed ECDSA" -tls1_3 -cert $tmp/ec.pem -key $tmp/ec.key
case_ "TLS 1.2, self-signed RSA"   -tls1_2 -cert $tmp/rsa.pem -key $tmp/rsa.key

print -- "\n$pass passed, $fail failed"
[[ $fail == 0 ]]
