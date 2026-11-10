#!/bin/zsh
# Trust settings decide, through the real handshake. Interactive: macOS asks
# for your password at each trust-settings change, so run it yourself
# (in Claude Code: ! tests/trust-settings.sh).
#
# A throwaway CA signs a localhost certificate and goes into the LOGIN
# keychain, which stock Zig never read (it read only SystemRootCertificates
# and System.keychain, and ignored trust settings):
#   0. no trust setting   -> refused (the CA is not trusted some other way)
#   1. trusted root       -> accepted: the server receives bwcui's HTTP request
#   2. Never Trust        -> refused with macOS's reason, no HTTP request
# The CA and its trust settings are removed again, whatever happens.
set -euo pipefail
root=${0:A:h:h}
tmp=$root/tmp/trust-settings; rm -rf $tmp; mkdir -p $tmp/home
kc=$HOME/Library/Keychains/login.keychain-db
cn="bitwarden-cui throwaway test CA $$"
if [[ -z ${BWCUI_CLI:-} ]]; then (cd $root && zig build cli -Doptimize=ReleaseSafe); fi
cui=${BWCUI_CLI:-$root/zig-out/bin/bwcui}
sec=${BWCUI_SECURITY:-security}

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $tmp/ca.key -out $tmp/ca.pem \
  -subj "/CN=$cn" -days 2 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $tmp/leaf.key -out $tmp/leaf.csr -subj /CN=localhost 2>/dev/null
print -- "subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE" > $tmp/leaf.ext
openssl x509 -req -in $tmp/leaf.csr -CA $tmp/ca.pem -CAkey $tmp/ca.key -CAcreateserial -days 2 \
  -extfile $tmp/leaf.ext -out $tmp/leaf.pem 2>/dev/null

srv=""; added=""
cleanup() {
  [[ -n $srv ]] && kill $srv 2>/dev/null
  if [[ -n $added ]]; then
    $sec remove-trusted-cert $tmp/ca.pem 2>/dev/null || true
    $sec delete-certificate -c "$cn" $kc >/dev/null 2>&1 || true
    print -- "(throwaway CA removed from the login keychain)"
  fi
}
trap cleanup EXIT

pass=0; fail=0
ok()  { pass=$((pass+1)); print -- "ok   $1" }
bad() { fail=$((fail+1)); print -- "FAIL $1" }

# One login against a fresh TLS 1.3 server in plain mode, which writes
# whatever the client sends to server.out: a request there means the
# handshake, and so the trust check, passed.
# Its stdin is a FIFO held open read-write here, so it never sees EOF and
# no feeder process outlives it.
mkfifo $tmp/in; exec 3<>$tmp/in
login() { # expect: accepted | refused, label
  local port=$(( 20000 + RANDOM % 20000 ))
  : >$tmp/server.out
  openssl s_server -accept $port -tls1_3 -cert $tmp/leaf.pem -key $tmp/leaf.key -quiet \
    <&3 >$tmp/server.out 2>/dev/null &
  srv=$!
  local i; for i in {1..50}; do nc -z 127.0.0.1 $port 2>/dev/null && break; sleep 0.1; done
  env -i HOME=$HOME PATH=$PATH BWCUI_HOME=$tmp/home BWCUI_PASSWORD=unused \
    $cui login https://localhost:$port nobody@example.invalid >$tmp/out 2>&1 &
  local cpid=$!
  ( sleep 10; kill $cpid 2>/dev/null ) &
  local wd=$!
  wait $cpid 2>/dev/null || true
  kill $wd 2>/dev/null || true
  kill $srv 2>/dev/null; wait $srv 2>/dev/null || true; srv=""
  local out=$(<$tmp/out) req=$(head -1 $tmp/server.out)
  if [[ $1 == accepted ]]; then
    if [[ $req == "POST /identity/accounts/prelogin "* && $out != *CertificateNotTrusted* ]]
    then ok "$2: accepted (server got: $req)"
    else bad "$2: not accepted (client: ${out:-nothing}; server got: ${req:-nothing})"; fi
  else
    if [[ -z $req && $out == *CertificateNotTrusted* ]]
    then ok "$2: refused ($out)"
    else bad "$2: not refused (client: ${out:-nothing}; server got: ${req:-nothing})"; fi
  fi
}

login refused "no trust setting"

print -- "Adding the throwaway CA to the login keychain as a trusted root (macOS asks for your password)…"
added=1
$sec add-trusted-cert -r trustRoot -p ssl -k $kc $tmp/ca.pem
sleep 2  # trustd picks up trust-settings changes asynchronously
login accepted "trusted root in the login keychain"

print -- "Marking it Never Trust (macOS asks again)…"
$sec remove-trusted-cert $tmp/ca.pem
# trust settings only: the certificate stays in the login keychain from step 1
$sec add-trusted-cert -r deny -p ssl $tmp/ca.pem
sleep 2
# a CA missing from the keychain would be refused as unknown, not as denied
if ! $sec find-certificate -c "$cn" $kc >/dev/null 2>&1; then
  bad "Never Trust: the CA is not in the login keychain, so a refusal would prove nothing"
else
  login refused "Never Trust"
fi

print -- "\n$pass passed, $fail failed"
[[ $fail == 0 ]]
