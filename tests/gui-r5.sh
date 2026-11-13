#!/bin/zsh
# Window checks for the round-4 QA findings (qa/reports/r4/): the real GUI
# code in the headless harness, as the owner (mode "r5") and as the org
# member of tests/fixtures/add_member.py (mode "r5m"), on items this script
# creates on the live test Vaultwarden and purges afterwards.
#
#   SECRETSPEC_REASON="bitwarden-cui GUI r5" secretspec run --profile default -- tests/gui-r5.sh
#
# BWCUI / HARNESS=<path> test those binaries instead of building.
set -uo pipefail
root=${0:A:h:h}
tmp=$root/tmp/gui-r5; rm -rf $tmp; mkdir -p $tmp/out $tmp/mout
if [[ -z ${HARNESS:-} ]]; then (cd $root && zig build && zig build cli -Doptimize=ReleaseSafe) || exit 1; fi
cui=${BWCUI:-$root/zig-out/bin/bwcui}
harness=${HARNESS:-$root/zig-out/bin/bwcui-harness}
export BWCUI_HOME=$tmp/bwcui BWCUI_PASSWORD=$BWCUI_TEST_PASSWORD
pass=0; fail=0
ok()  { pass=$((pass+1)); print -r -- "ok   $1" }
bad() { fail=$((fail+1)); print -r -- "FAIL $1"; [[ -n ${2:-} ]] && print -r -- "$2" | head -20 }
eqv() { [[ $2 == $3 ]] && ok "$1" || bad "$1" "got:  $2"$'\n'"want: $3" }
has() { [[ $2 == *$3* ]] && ok "$1 ($2)" || bad "$1" "got:  $2"$'\n'"want: *$3*" }

marker="gui-r5 fixture"
owner() { BWCUI_HOME=$tmp/bwcui BWCUI_PASSWORD=$BWCUI_TEST_PASSWORD $cui "$@" }
sweep() {
  owner login "$BWCUI_TEST_SERVER" "$BWCUI_TEST_EMAIL" >/dev/null 2>&1
  for id in $(owner dump 2>/dev/null | jq -r --arg m "$marker" '.[] | select(((.notes // "") | startswith($m)) or ((.name // "") | test("r5m? "))) | .id'); do
    owner delete $id --permanent >/dev/null 2>&1
  done
}
owner login "$BWCUI_TEST_SERVER" "$BWCUI_TEST_EMAIL" >/dev/null || { print -- "FAIL login"; exit 1 }
trap sweep EXIT
sweep
mk() { print -r -- $1 | owner create }
nul=$(mk "$(jq -nc --arg m "$marker" '{type:1,name:"r5 nul",notes:($m + "\u0000tail"),login:{username:"u",password:"pre\u0000post",uris:[{uri:"https://a.example\u0000.evil",match:null}]},fields:[{name:"f",value:"x\u0000y",type:0}]}')") || bad "create r5 nul"
nulname=$(mk "$(jq -nc --arg m "$marker" '{type:2,name:"\u0000r5 nulname",notes:$m,secureNote:{type:0}}')") || bad "create r5 nulname"
plain=$(mk "$(jq -nc --arg m "$marker" '{type:2,name:"r5 plain",notes:$m,secureNote:{type:0}}')") || bad "create r5 plain"
mk "$(jq -nc --arg m "$marker" '{type:2,name:"r5 trash",notes:$m,secureNote:{type:0}}')" >/dev/null || bad "create r5 trash"
mk "$(jq -nc --arg m "$marker" '{type:1,name:"r5 reprompt",notes:$m,reprompt:1,login:{username:"u",password:"rp-secret"}}')" >/dev/null || bad "create r5 reprompt"
owner sync >/dev/null
rev_nul=$(owner dump-cached | jq -r --arg id $nul '.[] | select(.id==$id) | .revisionDate')

if ! printf %s "$BWCUI_TEST_PASSWORD" | $harness r5 $tmp/out 2>$tmp/harness.log; then
  bad "harness r5" "$(tail -20 $tmp/harness.log)"
else
  r=$tmp/out/r5.json
  # R4-02: the editor cannot hold a NUL: it does not open, and says why
  eqv "R4-02: an item with NUL in its values does not open in the editor" "$(jq -r .nul_opened $r)" false
  has "R4-02: and says so" "$(jq -r .nul_toast $r)" "cannot be edited"
  eqv "R4-02: nor one whose name starts with NUL" "$(jq -r .nulname_opened $r)" false
  # busy: a background sync in flight
  eqv "busy: the sync was in flight" "$(jq -r '[.save_held, .trash_held, .rp_held] | all' $r)" true
  eqv "busy: Save during a sync: no error" "$(jq -r .save_err $r)" ""
  eqv "busy: it waits for the sync" "$(jq -r .save_waiting $r)" true
  eqv "busy: then saves" "$(jq -r .save_closed $r)" true
  eqv "busy: Item saved" "$(jq -r .save_toast $r)" "Item saved"
  eqv "a successful save clears 'Sync failed'" "$(jq -r .sync_failed_cleared $r)" true
  eqv "busy: Move to trash confirmed during a sync is taken" "$(jq -r .trash_ok_enabled $r)" true
  eqv "busy: and done" "$(jq -r .trash_gone $r)" true
  eqv "busy: the re-prompt asks during a sync" "$(jq -r .rp_asked $r)" true
  eqv "busy: and is not refused" "$(jq -r .rp_err $r)" ""
  eqv "busy: then copies" "$(jq -r .rp_copied $r)" "rp-secret"
  if [[ $(jq -r .touchid_available $r) == true ]]; then
    eqv "busy: Touch ID switched on during a sync" "$(jq -r .tid_on $r)" true
    e=$(jq -r .gone_err $r)
    [[ $e != *fingerprints* && $e == *"master password"* ]] && ok "R4-03: Touch ID's file gone: the right reason ($e)" || bad "R4-03: message" "$e"
    eqv "R4-03: and its button goes" "$(jq -r .gone_button $r)" false
  else
    print -- "(Touch ID checks skipped: no Secure Enclave)"
  fi
  eqv "lock screen: Log out is there" "$(jq -r .logout_on_screen $r)" true
  eqv "lock screen: Log out asks first" "$(jq -r .logout_asked $r)" true
  eqv "lock screen: asking keeps the account" "$(jq -r .account_kept $r)" true
  eqv "lock screen: confirmed, it logs out" "$(jq -r .logged_out $r)" true
  e=$(jq -r .email_bad $r); [[ -n $e && $e != "Enter your email address." && $e == *"@"* ]] && ok "login: text that is not an email says so ($e)" || bad "login: not-an-email message" "$e"
  eqv "login: an empty email" "$(jq -r .email_empty $r)" "Enter your email address."
fi
owner login "$BWCUI_TEST_SERVER" "$BWCUI_TEST_EMAIL" >/dev/null
[[ $(owner dump | jq -r --arg id $nul '.[] | select(.id==$id) | .revisionDate') == $rev_nul ]] && ok "R4-02: the NUL item is untouched on the server" || bad "R4-02: the NUL item changed"
eqv "busy: the save reached the server" "$(owner dump-cached | jq -r --arg id $plain '.[] | select(.id==$id) | .notes')" "after"

# ---- the org member
if [[ -n ${BWCUI_TEST_MEMBER_PASSWORD:-} ]]; then
  ids=$(python3 -I $root/tests/fixtures/add_member.py "$BWCUI_TEST_SERVER" "$BWCUI_TEST_EMAIL" "$BWCUI_TEST_PASSWORD" \
        "$BWCUI_TEST_MEMBER_EMAIL" "$BWCUI_TEST_MEMBER_PASSWORD" | tail -1)
  org=$(jq -r .organizationId <<<$ids); roc=$(jq -r .readOnly <<<$ids); hpc=$(jq -r .hidePasswords <<<$ids)
  mk "$(jq -nc --arg o $org --arg c $hpc --arg m "$marker" '{type:1,name:"r5m hide",notes:$m,organizationId:$o,collectionIds:[$c],login:{username:"m-user",password:"m-pw",totp:"JBSWY3DPEHPK3PXP"},fields:[{name:"h",value:"m-hf",type:1}]}')" >/dev/null || bad "create r5m hide"
  mk "$(jq -nc --arg o $org --arg c $hpc --arg m "$marker" '{type:3,name:"r5m card",notes:$m,organizationId:$o,collectionIds:[$c],card:{brand:"Visa",number:"4111111111111111",code:"123"}}')" >/dev/null || bad "create r5m card"
  ro=$(mk "$(jq -nc --arg o $org --arg c $roc --arg m "$marker" '{type:1,name:"r5m ro",notes:$m,organizationId:$o,collectionIds:[$c],login:{username:"ro",password:"ro-pw"}}')") || bad "create r5m ro"
  rev_ro=$(owner dump | jq -r --arg id $ro '.[] | select(.id==$id) | .revisionDate')
  export BWCUI_HOME=$tmp/member BWCUI_PASSWORD=$BWCUI_TEST_MEMBER_PASSWORD
  $cui login "$BWCUI_TEST_SERVER" "$BWCUI_TEST_MEMBER_EMAIL" >/dev/null || bad "member login"
  if ! printf %s "$BWCUI_TEST_MEMBER_PASSWORD" | $harness r5m $tmp/mout 2>$tmp/harness-m.log; then
    bad "harness r5m" "$(tail -20 $tmp/harness-m.log)"
  else
    r=$tmp/mout/r5m.json
    eqv "R4-01: ⌘P copies no hidden password" "$(jq -r .copy_p $r)" ""
    eqv "R4-01: ⌘T copies no code from a hidden key" "$(jq -r .copy_t $r)" ""
    eqv "R4-01: ⌘U still copies the username" "$(jq -r .copy_u $r)" "m-user"
    eqv "R4-01: no verification code shown" "$(jq -r .totp_copy_shown $r)" false
    s=$(jq -r .card_sub $r); [[ $s != *1111* && $s == *Visa* ]] && ok "R4-04: a hidden card's list line has no digits ($s)" || bad "R4-04: list line" "$s"
    eqv "read-only: Edit is offered" "$(jq -r .ro_edit_shown $r)" true
    eqv "read-only: the editor opens" "$(jq -r .ro_editor $r)" true
    eqv "read-only: the name cannot be changed" "$(jq -r .ro_name_locked $r)" true
    eqv "read-only: Favorite saves" "$(jq -r .ro_saved_fav $r)" true
    eqv "read-only: no error" "$(jq -r .ro_save_err $r)" ""
    eqv "read-only: and back" "$(jq -r .ro_back $r)" true
  fi
  export BWCUI_HOME=$tmp/bwcui BWCUI_PASSWORD=$BWCUI_TEST_PASSWORD
  eqv "read-only: the shared item is untouched" "$(owner dump | jq -r --arg id $ro '.[] | select(.id==$id) | .revisionDate')" "$rev_ro"
else
  print -- "(member checks skipped: no BWCUI_TEST_MEMBER_PASSWORD)"
fi

print -- "\n$pass passed, $fail failed"
(( fail == 0 ))
