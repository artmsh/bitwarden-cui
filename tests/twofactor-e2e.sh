#!/bin/zsh
# Browser-based second steps, end to end: WebAuthn (security key / passkey)
# and Duo.
#
#   tests/twofactor-e2e.sh           connector legs only: synthetic WebAuthn
#                                    credential and challenge, Duo redirect;
#                                    no server writes
#   SECRETSPEC_REASON=... secretspec run --profile default -- tests/twofactor-e2e.sh --server
#                                    full login of the Argon2 fixture account,
#                                    whose WebAuthn key fixtures/enable_webauthn.py registered
#
# The real web-vault connector pages run in headless Chrome (WebAuthn with a
# CDP virtual authenticator); their bitwarden:// callbacks go through
# `bwcui parse-callback`, the path the GUI takes after
# ASWebAuthenticationSession returns.
#
# Duo itself (AuthUrl -> Duo login -> redirect, and the server's code
# exchange with Duo) needs a Duo tenant, so only the leg from Duo's redirect
# onward is exercised: the redirect connector with client=desktop, as
# Vaultwarden builds redirect_uri for client_id=desktop.
set -euo pipefail
root=${0:A:h:h}
server=${BWCUI_TEST_SERVER:-https://vault.example}
tmp=$root/tmp/webauthn; rm -rf $tmp; mkdir -p $tmp
(cd $root && zig build cli -Doptimize=ReleaseSafe)
cui=$root/zig-out/bin/bwcui
py() { python3 -I "$@" }
rp=${${server#https://}%%[:/]*}

if [[ ${1:-} != --server ]]; then
  py $root/tests/fixtures/webauthn_synth.py make $rp $tmp
  url=$($cui webauthn-url $server < $tmp/challenge.json)
  cb=$(bb $root/tests/cdp_connector.clj "$url" $tmp/cred.json)
  print -r -- "callback: ${cb[1,60]}…"
  $cui parse-callback "$cb" > $tmp/token.json
  py $root/tests/fixtures/webauthn_synth.py verify $tmp $tmp/token.json ${server%/}
  print "ok   WebAuthn connector leg"
  # Duo: the URL Duo's 302 lands on; '+', '/', '=' and '|' must survive
  code='duo+code/1==' state='st|ate%9'
  enc() { python3 -Ic 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1],safe=""))' $1 }
  cb=$(bb $root/tests/cdp_connector.clj "${server%/}/duo-redirect-connector.html?client=desktop&code=$(enc $code)&state=$(enc $state)")
  print -r -- "callback: $cb"
  # a '|' inside the code would make "code|state" ambiguous: must be refused
  if $cui parse-callback "$cb" >/dev/null 2>&1; then print "FAIL ambiguous Duo code accepted"; exit 1; fi
  code='duo+code/1==' state='st&ate=9'
  cb=$(bb $root/tests/cdp_connector.clj "${server%/}/duo-redirect-connector.html?client=desktop&code=$(enc $code)&state=$(enc $state)")
  got=$($cui parse-callback "$cb")
  [[ $got == "$code|$state" ]] && print "ok   Duo redirect connector leg ($got)" || { print "FAIL Duo token: $got"; exit 1 }
  exit 0
fi

export BWCUI_HOME=$tmp/bwcui BWCUI_PASSWORD=$BWCUI_TEST_ARGON_PASSWORD
print -r -- "$BWCUI_TEST_WEBAUTHN_CRED" > $tmp/cred.json
set +e
$cui login $server "$BWCUI_TEST_ARGON_EMAIL" > $tmp/login.txt; rc=$?
set -e
(( rc == 2 )) || { cat $tmp/login.txt; print "FAIL expected a two-step challenge (exit 2), got $rc"; exit 1 }
grep -q ' 7=' $tmp/login.txt || { cat $tmp/login.txt; print "FAIL WebAuthn not offered"; exit 1 }
url=$(sed -n 's/^webauthn-url: //p' $tmp/login.txt)
cb=$(bb $root/tests/cdp_connector.clj "$url" $tmp/cred.json)
token=$($cui parse-callback "$cb")
$cui login $server "$BWCUI_TEST_ARGON_EMAIL" --method 7 --code "$token" | tee $tmp/ok.txt
grep -q '^logged in as' $tmp/ok.txt && print "ok   WebAuthn login" || { print "FAIL WebAuthn login"; exit 1 }
# a replayed assertion must be rejected (sign counter / challenge consumed)
set +e
$cui login $server "$BWCUI_TEST_ARGON_EMAIL" --method 7 --code "$token" > $tmp/replay.txt 2>&1; rc=$?
set -e
(( rc != 0 )) && print "ok   replayed assertion rejected" || { print "FAIL replay accepted"; exit 1 }
