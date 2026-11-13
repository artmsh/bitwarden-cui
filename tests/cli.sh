#!/bin/zsh
# Command-line checks for the findings of qa/reports/000-FINAL-QA-REPORT.md
# (M*, m*, p*, i*), of round 2, qa/reports/r2/000-ROUND2-REPORT.md (R2-*),
# and R3-08 of round 3 (needs the member of tests/fixtures/add_member.py).
#
# The offline part needs nothing but the binary (local fake servers stand in
# for unreachable, silent and plain-http servers). The live part runs when the
# secretspec profile is loaded, against the test Vaultwarden with the
# official `bw` CLI as oracle; every item it creates is purged on exit.
#
#   tests/cli.sh                                         # offline only
#   SECRETSPEC_REASON="bitwarden-cui CLI" secretspec run --profile default -- tests/cli.sh
#
# BWCUI=<path> tests that binary instead of building one.
set -uo pipefail
root=${0:A:h:h}
if [[ -z ${BWCUI:-} ]]; then
  (cd $root && zig build cli -Doptimize=ReleaseSafe) || exit 1
  cui=$root/zig-out/bin/bwcui
else
  cui=$BWCUI
fi
tmp=$root/tmp/cli-checks; rm -rf $tmp; mkdir -p $tmp
pass=0; fail=0
ok()  { pass=$((pass+1)); print -r -- "ok   $1" }
bad() { fail=$((fail+1)); print -r -- "FAIL $1"; [[ -n ${2:-} ]] && print -r -- "$2" | head -20 }
# run: rc, out, err of one command (stdin from $IN if set)
run() {
  local i=${IN:-/dev/null}
  "$@" < $i > $tmp/out 2> $tmp/err; rc=$?
  out=$(<$tmp/out); err=$(<$tmp/err)
}
# a clean failure: exit 1, one "bwcui: <sentence>" line, no Zig error name or panic
clean_fail() {
  local what=$1 want=${2:-}
  if (( rc != 1 )); then bad "$what: exit $rc, not 1" "$err"; return; fi
  if [[ $err != bwcui:* || $err == *"panic"* || $err == *"error: "* || $err == *" " ]]; then bad "$what: not a clean message" "$err"; return; fi
  if [[ -n $want && $err != *$want* ]]; then bad "$what: message lacks '$want'" "$err"; return; fi
  ok "$what ($err)"
}

export BWCUI_HOME=$tmp/home
unset BWCUI_PASSWORD

# ---------------------------------------------------------------- offline

# M7: stdout opened for append keeps what the file had
printf 'HEADER\n' > $tmp/append.txt
$cui generate --length 10 >> $tmp/append.txt
$cui generate --length 10 >> $tmp/append.txt
if [[ $(wc -l < $tmp/append.txt | tr -d ' ') == 3 && $(head -1 $tmp/append.txt) == HEADER ]]; then ok "M7: >> appends"; else bad "M7: >> appends" "$(od -c $tmp/append.txt | head -5)"; fi

# p2: generate validates its options
for a in "--length 0" "--length 4" "--length 129" "--length" "--length abc" "--length 4294967296" "--length -5" "--passphrase --words 2" "--passphrase --words 21" "--passphrase --words" "--bogus 1"; do
  run $cui generate ${=a}; clean_fail "p2: generate $a"
done
run $cui generate --length 5; [[ $rc == 0 && ${#out} == 5 ]] && ok "p2: generate --length 5" || bad "p2: generate --length 5" "$out $err"
run $cui generate --length 128; [[ $rc == 0 && ${#out} == 128 ]] && ok "p2: generate --length 128" || bad "p2: generate --length 128" "$out $err"
run $cui generate --passphrase --words 3; [[ $rc == 0 && $(print -r -- $out | tr '-' '\n' | wc -l | tr -d ' ') == 3 ]] && ok "p2: --passphrase --words 3" || bad "p2: passphrase 3" "$out $err"

# p1: the state directory
mkdir -p $tmp/fakehome
run env BWCUI_HOME= HOME=$tmp/fakehome BWCUI_PASSWORD=x $cui sync
[[ $rc == 1 && $err == *"not logged in"* && -d "$tmp/fakehome/Library/Application Support/BitwardenCUI" ]] && ok "p1: empty BWCUI_HOME means the default folder" || bad "p1: empty BWCUI_HOME" "$err"
print x > $tmp/notadir
run env BWCUI_HOME=$tmp/notadir BWCUI_PASSWORD=x $cui sync; clean_fail "p1: BWCUI_HOME is a file" "notadir"

# R2-16: generate needs no data folder and no network settings
mkdir -p $tmp/genhome
run env BWCUI_HOME= HOME=$tmp/genhome $cui generate
[[ $rc == 0 && -z $(ls -A $tmp/genhome) ]] && ok "R2-16: generate leaves the data folder alone" || bad "R2-16: generate created" "$(cd $tmp/genhome && fd -H . | head -5)"
run env BWCUI_HTTP_TIMEOUT_MS= $cui generate; [[ $rc == 0 && -n $out ]] && ok "R2-16: an empty BWCUI_HTTP_TIMEOUT_MS is unset" || bad "R2-16: empty timeout variable" "$err"
run env BWCUI_HTTP_TIMEOUT_MS=abc $cui generate; [[ $rc == 0 && -n $out ]] && ok "R2-16: generate ignores the network settings" || bad "R2-16: generate and a bad timeout" "$err"
run env BWCUI_HOME=$tmp/h-badenv BWCUI_HTTP_TIMEOUT_MS=abc BWCUI_PASSWORD=x $cui sync; clean_fail "R2-16: a bad BWCUI_HTTP_TIMEOUT_MS is a sentence" "milliseconds"
mkdir -p $tmp/corrupt; print '{' > $tmp/corrupt/account.json
run env BWCUI_HOME=$tmp/corrupt BWCUI_PASSWORD=x $cui sync; clean_fail "p1: corrupt account.json is not 'not logged in'" "account.json"
run env BWCUI_HOME=$tmp/empty-home BWCUI_PASSWORD=x $cui sync; clean_fail "p1: no account" "not logged in"

# m9, p1: two-step callbacks
run $cui parse-callback 'bitwarden://webauthn-callback?error='; clean_fail "m9: empty connector error has a reason" "without a reason"
run $cui parse-callback 'bitwarden://webauthn-callback?error=NotAllowedError'; clean_fail "m9: connector error passed on" "NotAllowedError"
run $cui parse-callback 'https://evil.example/webauthn-callback?data=x'; clean_fail "p1: bad callback is a sentence" "callback"

# local fake servers: plain http (records what it got), silent (accepts, never answers)
cat > $tmp/fake.py <<'EOF'
import socket, sys, threading, time
mode, portfile, logfile = sys.argv[1], sys.argv[2], sys.argv[3]
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 0)); s.listen(16)
open(portfile, "w").write(str(s.getsockname()[1]))
held = []
while True:
    c, _ = s.accept()
    held.append(c)
    if mode == "record":
        c.settimeout(1)
        try: data = c.recv(65536)
        except Exception: data = b""
        open(logfile, "ab").write(b"CONN " + data + b"\n")
        c.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
        c.close()
EOF
python3 -I $tmp/fake.py record $tmp/plain.port $tmp/plain.log & plain_pid=$!
python3 -I $tmp/fake.py silent $tmp/silent.port $tmp/silent.log & silent_pid=$!
trap 'kill $plain_pid $silent_pid 2>/dev/null' EXIT
for i in {1..50}; do [[ -s $tmp/plain.port && -s $tmp/silent.port ]] && break; sleep 0.1; done
pport=$(<$tmp/plain.port); sport=$(<$tmp/silent.port)
: > $tmp/plain.log

# M9: no plain-http login, nothing sent
export BWCUI_PASSWORD=not-a-real-password
run env BWCUI_HOME=$tmp/h-http $cui login http://127.0.0.1:$pport nobody@example.invalid
clean_fail "M9: http:// server refused" "https://"
[[ ! -s $tmp/plain.log ]] && ok "M9: nothing reached the plain-http server" || bad "M9: the plain-http server received" "$(head -c 300 $tmp/plain.log)"
run env BWCUI_HOME=$tmp/h-http2 $cui login vault.example nobody@example.invalid
clean_fail "M9: a server without a scheme is refused" "https://"

# M5: a silent server times out
t0=$(date +%s)
run env BWCUI_HOME=$tmp/h-silent BWCUI_HTTP_TIMEOUT_MS=2000 timeout 30 $cui login https://127.0.0.1:$sport nobody@example.invalid
t1=$(date +%s)
clean_fail "M5: silent server gives up" "did not answer"
(( t1 - t0 < 10 )) && ok "M5: gave up after $((t1 - t0)) s (limit 2 s of silence)" || bad "M5: took $((t1 - t0)) s"

# m2: transport failures are told apart
python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])' > $tmp/closed.port
run env BWCUI_HOME=$tmp/h-refused $cui login https://127.0.0.1:$(<$tmp/closed.port) nobody@example.invalid
clean_fail "m2: connection refused" "refused"
run env BWCUI_HOME=$tmp/h-dns $cui login https://no-such-host.invalid nobody@example.invalid
clean_fail "m2: unknown host" "not found"

# R2-12: no server is not bitwarden.com (refused before any request)
t0=$(date +%s)
run env BWCUI_HOME=$tmp/h-noserver $cui login '' nobody@example.invalid
clean_fail "R2-12: login '' is refused" "https://vault.bitwarden.com"
run env BWCUI_HOME=$tmp/h-noserver $cui login '  ' nobody@example.invalid
clean_fail "R2-12: login with a blank server is refused" "No server"

# p2: an unknown two-step method is a usage error, nothing is sent
run env BWCUI_HOME=$tmp/h-method $cui login https://127.0.0.1:$pport nobody@example.invalid --method 99 --code 123456
clean_fail "p2: login --method 99" "method"
unset BWCUI_PASSWORD

# ---------------------------------------------------------------- live
if [[ -z ${BWCUI_TEST_SERVER:-} || -z ${BWCUI_TEST_PASSWORD:-} ]]; then
  print -- "\n(live checks skipped: no secretspec profile)"
  print -- "\n$pass passed, $fail failed"; (( fail == 0 )); exit
fi

export BITWARDENCLI_APPDATA_DIR=$root/tmp/bw-home NODE_EXTRA_CA_CERTS=$root/tests/fixtures/home-ca.pem
export BWCUI_HOME=$tmp/live BWCUI_PASSWORD=$BWCUI_TEST_PASSWORD
bw logout >/dev/null 2>&1 || true
bw config server "$BWCUI_TEST_SERVER" >/dev/null
export BW_SESSION=$(bw login "$BWCUI_TEST_EMAIL" "$BWCUI_TEST_PASSWORD" --raw)
created=()
cleanup() {
  for id in $created; do $cui delete $id --permanent >/dev/null 2>&1 || print -- "WARN: could not purge $id"; done
  # (mk runs in $(…), a subshell: its ids do not reach $created) everything this script names
  for id in $($cui dump-cached 2>/dev/null | jq -r '.[] | select(.name | startswith("cli.sh ")) | .id'); do $cui delete $id --permanent >/dev/null 2>&1; done
  bw logout >/dev/null 2>&1 || true
  kill $plain_pid $silent_pid 2>/dev/null
}
trap cleanup EXIT
$cui login "$BWCUI_TEST_SERVER" "$BWCUI_TEST_EMAIL" >/dev/null || { bad "login"; exit 1 }
bwget() { bw sync >/dev/null; bw get item $1 }
bwedit() { bw edit item $1 "$(print -rn -- $2 | bw encode)" >/dev/null }
mk() { local id; id=$(print -r -- $1 | $cui create) && created+=($id) && print -r -- $id }
# leftovers of an interrupted earlier run
for id in $($cui dump-cached | jq -r '.[] | select(.name | startswith("cli.sh ")) | .id'); do $cui delete $id --permanent >/dev/null; done

# M8 and p1: malformed drafts fail cleanly, before anything is sent
for j in '{"type":-1,"name":"x"}' '{"type":256,"name":"x"}' '{"type":4294967296,"name":"x"}' '{"type":7,"name":"x"}' \
         '{"type":1,"name":"x","fields":[{"name":"a","value":"b","type":-1}]}' \
         '{"type":1,"name":"x","fields":[{"name":"a","value":"b","type":3,"linkedId":4294967296}]}' \
         '{"type":1,"name":"x","login":{"uris":[{"uri":"https://x","match":300}]}}' \
         '' 'not json' '{"type":1,"name":"a","name":"b"}' '[]'; do
  print -rn -- $j > $tmp/draft.json
  IN=$tmp/draft.json run $cui create; clean_fail "M8/p1: create <<< ${j:0:60}"
done

# M3: SSH key material survives create
priv=$'-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA-qa\n-----END OPENSSH PRIVATE KEY-----'
id=$(mk "$(jq -nc --arg p "$priv" '{type:5,name:"cli.sh SSH",sshKey:{privateKey:$p,publicKey:"ssh-ed25519 AAAA qa@host",keyFingerprint:"SHA256:qa"}}')")
got=$(bwget $id | jq -c '.sshKey | {privateKey,publicKey,keyFingerprint}')
want=$(jq -nc --arg p "$priv" '{privateKey:$p,publicKey:"ssh-ed25519 AAAA qa@host",keyFingerprint:"SHA256:qa"}')
[[ $got == $want ]] && ok "M3: SSH key created with its key material" || bad "M3: SSH key material" "bw: $got"

# m4: create keeps the draft's password history
id=$(mk '{"type":1,"name":"cli.sh history","login":{"username":"u","password":"p"},"passwordHistory":[{"password":"oldpw","lastUsedDate":"2026-01-01T00:00:00.000Z"}]}')
got=$(bwget $id | jq -c '[.passwordHistory[]? | .password]')
[[ $got == '["oldpw"]' ]] && ok "m4: password history kept on create" || bad "m4: password history" "bw: $got"

# M2: a partial draft changes only what it names
vid=$(mk '{"type":1,"name":"cli.sh victim","notes":"keep me","favorite":true,"reprompt":1,"login":{"username":"victim","password":"hunter2","totp":"JBSWY3DPEHPK3PXP","uris":[{"uri":"https://victim.example","match":0}]},"fields":[{"name":"pin","value":"1234","type":1}]}')
before=$(bwget $vid)
print -rn '{"name":"cli.sh victim renamed"}' > $tmp/draft.json
IN=$tmp/draft.json run $cui edit $vid
after=$(bwget $vid)
norm='{name,notes,favorite,reprompt,u:.login.username,p:.login.password,t:.login.totp,uris:[.login.uris[].uri],f:[.fields[]|{name,value,type}],h:[.passwordHistory[]?.password]}'
want=$(jq -c "$norm | .name=\"cli.sh victim renamed\"" <<<"$before")
got=$(jq -c "$norm" <<<"$after")
[[ $rc == 0 && $got == $want ]] && ok "M2: partial edit keeps the rest" || bad "M2: partial edit (rc $rc)" "want $want"$'\n'"got  $got"$'\n'"$err"
print -rn '{"login":{"username":null}}' > $tmp/draft.json
IN=$tmp/draft.json run $cui edit $vid
got=$(bwget $vid | jq -c "$norm")
want=$(jq -c '.u=null' <<<"$want")
[[ $rc == 0 && $got == $want ]] && ok "M2: null clears just that field" || bad "M2: null clears" "want $want"$'\n'"got  $got"

# R2-10: a whole part set to null, or another type's part, is refused, not ignored
for j in '{"login":null}' '{"card":{"number":"4111"}}' '{"type":1,"identity":{"firstName":"x"}}'; do
  print -rn -- $j > $tmp/draft.json
  IN=$tmp/draft.json run $cui edit $vid; clean_fail "R2-10: edit <<< $j" "\""
done
[[ $(bwget $vid | jq -c "$norm") == $want ]] && ok "R2-10: the item is unchanged" || bad "R2-10: the item changed"

# R2-14: a draft that changes nothing sends nothing; a revision in another notation matches
rev0=$(bwget $vid | jq -r .revisionDate)
print -rn '{}' > $tmp/draft.json
IN=$tmp/draft.json run $cui edit $vid
[[ $rc == 0 && $(bwget $vid | jq -r .revisionDate) == $rev0 ]] && ok "R2-14: edit {} leaves the revision alone ($err)" || bad "R2-14: edit {} (rc $rc)" "$rev0 -> $(bwget $vid | jq -r .revisionDate)"
offset_rev=$(print -r -- $rev0 | sed -E 's/(\.[0-9]{3})[0-9]*Z$/\1+00:00/')
print -r -- "$(jq -nc --arg r "$offset_rev" '{notes:"keep me too",revisionDate:$r}')" > $tmp/draft.json
IN=$tmp/draft.json run $cui edit $vid
[[ $rc == 0 && $(bwget $vid | jq -r .notes) == "keep me too" ]] && ok "R2-14: revisionDate $offset_rev matches $rev0" || bad "R2-14: +00:00 revision (rc $rc)" "$err"

# R2-15: password history dates
print -rn '{"type":1,"name":"cli.sh bad hist","passwordHistory":[{"password":"x","lastUsedDate":"not a date"}]}' > $tmp/draft.json
IN=$tmp/draft.json run $cui create; clean_fail "R2-15: a history date that is not a date" "lastUsedDate"
hid=$(mk '{"type":1,"name":"cli.sh hist now","login":{"password":"p"},"passwordHistory":[{"password":"old"}]}')
hd=$(bwget $hid | jq -r '.passwordHistory[0].lastUsedDate')
[[ $hd == $(date -u +%Y-%m-%d)* ]] && ok "R2-15: a history entry without a date is dated now ($hd)" || bad "R2-15: history date" "$hd"

# R2-11: delete, restore, edit say what they will not do
tid=$(mk '{"type":1,"name":"cli.sh trash","login":{"username":"t"}}')
run $cui delete $tid --perm; clean_fail "R2-11: delete --perm (a typo)" "--perm"
[[ $(bwget $tid | jq -r '.deletedDate') == null ]] && ok "R2-11: the typo deleted nothing" || bad "R2-11: the typo moved the item to the trash"
run $cui restore $tid; clean_fail "R2-11: restore of an item not in the trash" "not in the trash"
run $cui delete $tid; [[ $rc == 0 ]] && ok "R2-11: delete to trash" || bad "R2-11: delete" "$err"
print -rn '{"name":"edited in trash"}' > $tmp/draft.json
IN=$tmp/draft.json run $cui edit $tid; clean_fail "R2-11: edit of an item in the trash" "trash"
run $cui delete $tid; clean_fail "R2-11: delete of an item already in the trash" "already in the trash"
run $cui delete 00000000-0000-4000-8000-000000000000; clean_fail "R2-11: delete of an unknown id" "no item"
run $cui restore 00000000-0000-4000-8000-000000000000; clean_fail "R2-11: restore of an unknown id" "no item"

# m5: an edit based on an older revision is refused, unless forced
rid=$(mk '{"type":1,"name":"cli.sh race","login":{"username":"u","password":"p"}}')
old=$(bwget $rid)
bwedit $rid "$(jq -c '.name="set by bw" | .login.password="bw-pass"' <<<"$old")"
print -r -- "$(jq -c '.name="set by bwcui (stale)"' <<<"$old")" > $tmp/draft.json
IN=$tmp/draft.json run $cui edit $rid
clean_fail "m5: stale edit refused" "changed elsewhere"
[[ $(bwget $rid | jq -r .login.password) == bw-pass ]] && ok "m5: the other client's write survived" || bad "m5: other client's write lost"
IN=$tmp/draft.json run $cui edit $rid --force
[[ $rc == 0 && $(bwget $rid | jq -r .name) == "set by bwcui (stale)" ]] && ok "m5: --force overrides" || bad "m5: --force" "$err"

# M4: concurrent processes on one home
fails=0
for i in {1..20}; do
  ( $cui sync >/dev/null 2>>$tmp/conc.err ) & a=$!
  ( $cui sync >/dev/null 2>>$tmp/conc.err ) & b=$!
  wait $a $b
done
fails=$(grep -c . $tmp/conc.err 2>/dev/null); fails=${fails:-0}
(( fails == 0 )) && ok "M4: 40 concurrent syncs, no failure" || bad "M4: $fails concurrent sync failures" "$(sort $tmp/conc.err | uniq -c)"
jq -e .profile $BWCUI_HOME/vault.json >/dev/null && ok "M4: vault.json intact" || bad "M4: vault.json corrupt"
leftover=$(ls -A $BWCUI_HOME | grep '\.tmp$' || true)
[[ -z $leftover ]] && ok "M4: no temp files left" || bad "M4: temp files left" "$leftover"

# i1: dump carries every key of bw get item
gh=$(bw list items --search GitHub | jq -r '.[] | select(.name=="GitHub") | .id')
for id in $gh $vid; do
  missing=$(jq -n --argjson bw "$(bwget $id)" --argjson me "$($cui dump-cached | jq --arg id $id '.[] | select(.id==$id)')" \
    '[($bw | keys[]) as $k | select($me | has($k) | not) | $k] + [($bw.login // {} | keys[]) as $k | select($me.login | has($k) | not) | "login."+$k]')
  [[ $missing == '[]' ]] && ok "i1: dump has every bw get item key ($id)" || bad "i1: dump lacks keys" "$missing"
done

# m7: folder names
nf=$($cui sync | grep -o '[0-9]* folders')
for n in "" "   " "$(printf 'a%.0s' {1..1001})"; do
  run $cui folder-create "$n"; clean_fail "m7: folder-create '${n:0:10}…'"
done
[[ $($cui sync | grep -o '[0-9]* folders') == $nf ]] && ok "m7: no folder created" || bad "m7: a folder was created"

# R4: an edit that changes nothing sends nothing (README), however it is said
noop=$(mk '{"type":1,"name":"cli.sh noop","notes":"n","login":{"username":"u","password":"p","uris":[{"uri":"https://noop.example","match":null}]},"fields":[{"name":"f","value":"v","type":0}]}')
rev0=$($cui dump-cached | jq -r --arg id $noop '.[] | select(.id==$id) | .revisionDate')
for j in '{"name":"cli.sh noop"}' '{"login":{"username":"u"}}' '{"notes":"n","favorite":false,"folderId":null}' \
         '{"login":{"uris":[{"uri":"https://noop.example","match":null}]}}' '{"fields":[{"name":"f","value":"v","type":0}]}'; do
  print -r -- $j > $tmp/noop.json; IN=$tmp/noop.json run $cui edit $noop
  [[ $rc == 0 && $err == *"changes nothing"* ]] && ok "R4: edit $j changes nothing" || bad "R4: edit $j" "rc=$rc $err"
done
$cui dump-cached | jq -c --arg id $noop '.[] | select(.id==$id)' > $tmp/noop.json
IN=$tmp/noop.json run $cui edit $noop
[[ $rc == 0 && $err == *"changes nothing"* ]] && ok "R4: dump fed back to edit changes nothing" || bad "R4: dump fed back" "rc=$rc $err"
[[ $($cui dump | jq -r --arg id $noop '.[] | select(.id==$id) | .revisionDate') == $rev0 ]] \
  && ok "R4: the server's revision did not move" || bad "R4: an edit that changes nothing reached the server"

# R3-08: an org member's permissions, refused by the client in its own words
# (tests/fixtures/add_member.py: "Read-only" read-only, "Hidden passwords" hidden)
if [[ -n ${BWCUI_TEST_MEMBER_PASSWORD:-} ]]; then
  ids=$(python3 -I $root/tests/fixtures/add_member.py "$BWCUI_TEST_SERVER" "$BWCUI_TEST_EMAIL" "$BWCUI_TEST_PASSWORD" \
        "$BWCUI_TEST_MEMBER_EMAIL" "$BWCUI_TEST_MEMBER_PASSWORD" | tail -1)
  org=$(jq -r .organizationId <<<$ids); roc=$(jq -r .readOnly <<<$ids); hpc=$(jq -r .hidePasswords <<<$ids)
  ro=$(mk "$(jq -nc --arg o $org --arg c $roc '{type:1,name:"cli.sh ro",organizationId:$o,collectionIds:[$c],login:{username:"u",password:"ro-pw"}}')")
  hp=$(mk "$(jq -nc --arg o $org --arg c $hpc '{type:1,name:"cli.sh hide",organizationId:$o,collectionIds:[$c],login:{username:"u",password:"hide-pw",totp:"JBSWY3DPEHPK3PXP"},fields:[{name:"h",value:"hide-field",type:1},{name:"t",value:"plain-field",type:0}]}')")
  print -r -- '{"login":{"password":"hide-pw2"}}' | $cui edit $hp   # puts hide-pw in the history
  owner_rev=$($cui dump-cached | jq -r --arg id $ro '.[] | select(.id==$id) | .revisionDate')
  export BWCUI_HOME=$tmp/member BWCUI_PASSWORD=$BWCUI_TEST_MEMBER_PASSWORD
  if ! $cui login "$BWCUI_TEST_SERVER" "$BWCUI_TEST_MEMBER_EMAIL" >/dev/null; then bad "R3-08: member login"; else
    print -r -- '{"name":"cli.sh ro changed"}' > $tmp/ro.json
    IN=$tmp/ro.json run $cui edit $ro; clean_fail "R3-08: edit of a read-only item" "read-only"
    run $cui delete $ro; clean_fail "R3-08: delete of a read-only item" "read-only"
    run $cui delete $ro --permanent; clean_fail "R3-08: permanent delete of a read-only item" "read-only"
    hide=$($cui dump | jq -c --arg id $hp '.[] | select(.id==$id)')
    leaked=$(print -r -- $hide | grep -o 'hide-pw2\|hide-pw\|hide-field\|JBSWY3DPEHPK3PXP' | sort -u | tr '\n' ' ')
    [[ -z $leaked ]] && ok "R3-08: dump hides what the organization hides" || bad "R3-08: dump shows hidden values: $leaked"
    [[ $(jq -r '.login.username, (.fields[] | select(.name=="t") | .value)' <<<$hide | tr '\n' ' ') == "u plain-field " ]] \
      && ok "R3-08: dump keeps the visible values" || bad "R3-08: dump lost visible values" "$hide"
    run $cui totp $hp; clean_fail "R3-08: totp of a hidden-passwords item" "hidden"
    # dump's nulls fed back to edit would clear the hidden values: refused
    for j in '{"login":{"password":""}}' '{"login":{"totp":"x"}}' '{"fields":[]}' '{"fields":[{"name":"h","value":"guess","type":1},{"name":"t","value":"plain-field","type":0}]}'; do
      print -r -- $j > $tmp/hp.json; IN=$tmp/hp.json run $cui edit $hp; clean_fail "R3-08: edit $j of a hidden-passwords item" "hidden"
    done
    print -r -- '{"name":"cli.sh hide renamed"}' > $tmp/hp.json
    IN=$tmp/hp.json run $cui edit $hp; [[ $rc == 0 ]] && ok "R3-08: rename of a hidden-passwords item" || bad "R3-08: rename" "$err"
    # R4: what dump gives, fed back, keeps what the member cannot see
    $cui dump | jq -c --arg id $hp '.[] | select(.id==$id)' > $tmp/hp.json
    IN=$tmp/hp.json run $cui edit $hp
    [[ $rc == 0 && $err == *"changes nothing"* ]] && ok "R4: dump of a hidden-passwords item fed back changes nothing" || bad "R4: dump fed back" "rc=$rc $err"
    jq -c '.notes = "member note" | (.fields[] | select(.name=="t") | .value) = "plain-2"' $tmp/hp.json > $tmp/hp2.json
    IN=$tmp/hp2.json run $cui edit $hp
    [[ $rc == 0 ]] && ok "R4: an edited dump of a hidden-passwords item saves" || bad "R4: edited dump" "$err"
    # R4: a read-only item: favorite and folder are the member's own
    fid=$($cui folder-create "cli.sh member folder")
    [[ $fid == *-*-*-*-* ]] && ok "R4: folder-create prints the folder's id" || bad "R4: folder-create printed '$fid'"
    print -r -- "{\"favorite\":true,\"folderId\":\"$fid\"}" > $tmp/ro.json
    IN=$tmp/ro.json run $cui edit $ro; [[ $rc == 0 ]] && ok "R4: favorite and folder of a read-only item" || bad "R4: favorite/folder of a read-only item" "$err"
    [[ $($cui dump-cached | jq -c --arg id $ro '.[] | select(.id==$id) | [.favorite, .folderId]') == "[true,\"$fid\"]" ]] \
      && ok "R4: they stick" || bad "R4: favorite/folder not set" "$($cui dump-cached | jq -c --arg id $ro '.[] | select(.id==$id) | [.favorite, .folderId]')"
    print -r -- '{"favorite":false,"folderId":null}' > $tmp/ro.json
    IN=$tmp/ro.json run $cui edit $ro; [[ $rc == 0 ]] && ok "R4: and back" || bad "R4: favorite/folder back" "$err"
    print -r -- '{"favorite":true,"name":"cli.sh ro changed"}' > $tmp/ro.json
    IN=$tmp/ro.json run $cui edit $ro; clean_fail "R4: favorite with a rename of a read-only item" "read-only"
  fi
  python3 -I $root/tests/fixtures/folders.py "$BWCUI_TEST_SERVER" "$BWCUI_TEST_MEMBER_EMAIL" "$BWCUI_TEST_MEMBER_PASSWORD" remove "cli.sh member" >/dev/null
  export BWCUI_HOME=$tmp/live BWCUI_PASSWORD=$BWCUI_TEST_PASSWORD
  # the owner sees nothing changed but the rename
  [[ $($cui dump | jq -r --arg id $ro '.[] | select(.id==$id) | .revisionDate') == $owner_rev ]] \
    && ok "R3-08: the read-only item is untouched" || bad "R3-08: the read-only item changed"
  after=$($cui dump-cached | jq -c --arg id $hp '.[] | select(.id==$id) | [.name, .notes, .login.password, .login.totp, (.fields[] | .value), (.passwordHistory | length)]')
  [[ $after == '["cli.sh hide renamed","member note","hide-pw2","JBSWY3DPEHPK3PXP","hide-field","plain-2",1]' ]] \
    && ok "R3-08: the hidden values survive the member's edit" || bad "R3-08: hidden values changed" "$after"
else
  print -- "(R3-08 member checks skipped: no BWCUI_TEST_MEMBER_PASSWORD)"
fi

print -- "\n$pass passed, $fail failed"
(( fail == 0 ))
