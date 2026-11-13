#!/bin/zsh
# Touch ID unlock through the window: the real GUI code in the headless
# harness (mode "touchid") with the real Secure Enclave. Nobody is at the
# sensor, so the harness's enclave key is made without the Touch ID
# requirement; cancel and lockout are injected around the real call. A real
# finger: tests/touchid-manual.md.
#
#   SECRETSPEC_REASON="bitwarden-cui GUI touchid" secretspec run --profile default -- tests/gui-touchid.sh
set -uo pipefail
root=${0:A:h:h}
tmp=$root/tmp/gui-touchid; rm -rf $tmp; mkdir -p $tmp/out
if [[ -z ${HARNESS:-} ]]; then (cd $root && zig build && zig build cli -Doptimize=ReleaseSafe) || exit 1; fi
cui=${BWCUI:-$root/zig-out/bin/bwcui}
harness=${HARNESS:-$root/zig-out/bin/bwcui-harness}
export BWCUI_HOME=$tmp/bwcui BWCUI_PASSWORD=$BWCUI_TEST_PASSWORD
pass=0; fail=0
ok()  { pass=$((pass+1)); print -r -- "ok   $1" }
bad() { fail=$((fail+1)); print -r -- "FAIL $1"; [[ -n ${2:-} ]] && print -r -- "$2" | head -20 }
eqv() { [[ $2 == $3 ]] && ok "$1" || bad "$1" "got:  $2"$'\n'"want: $3" }

$cui login "$BWCUI_TEST_SERVER" "$BWCUI_TEST_EMAIL" >/dev/null || { print -- "FAIL login"; exit 1 }
if ! printf %s "$BWCUI_TEST_PASSWORD" | $harness touchid $tmp/out 2>$tmp/harness.log; then
  bad "harness touchid" "$(tail -20 $tmp/harness.log)"; print -- "\n$pass passed, $fail failed"; exit 1
fi
r=$tmp/out/touchid.json
eqv "no Touch ID button before it is turned on" "$(jq -r .button_before_enroll $r)" false
eqv "Settings offers it" "$(jq -r .toggle_shown $r)" true
eqv "turning it on enrolls" "$(jq -r .on_after_toggle $r)" true
eqv "the lock screen offers it" "$(jq -r .button_shown $r)" true
eqv "it unlocks without the master password" "$(jq -r .unlocked $r)" true
eqv "and syncs" "$(jq -r .synced $r)" true
n=$(jq -r .items $r); (( n > 0 )) && ok "the vault is open ($n items)" || bad "no items after Touch ID unlock"
eqv "a re-prompted item still asks for the master password" "$(jq -r .reprompt_asked $r)" true
eqv "after lock, the user key is not in memory" "$(jq -r .key_hits_after_lock $r)" 0
eqv "canceled: still locked" "$(jq -r .cancel_unlocked $r)" false
eqv "canceled: no error shown" "$(jq -r .cancel_err $r)" ""
eqv "canceled: still turned on" "$(jq -r .cancel_kept $r)" true
e=$(jq -r .lockout_err $r); [[ $e == *"Touch ID"* && $e == *"master password"* ]] && ok "locked out: says so ($e)" || bad "locked out: message" "$e"
eqv "locked out: still turned on" "$(jq -r .lockout_kept $r)" true
e=$(jq -r .damaged_err $r); [[ $e == *"turned off"* ]] && ok "a damaged enrollment: says so ($e)" || bad "damaged: message" "$e"
eqv "a damaged enrollment is deleted" "$(jq -r .damaged_deleted $r)" true
eqv "and its button goes" "$(jq -r .damaged_button $r)" false
eqv "the master password still unlocks" "$(jq -r .damaged_password_unlock $r)" true
eqv "turning it on again works" "$(jq -r .on_again $r)" true
eqv "turning it off deletes the enrollment" "$(jq -r .off_deleted $r)" true
eqv "on once more" "$(jq -r .on_third $r)" true
eqv "Log out deletes the enrollment" "$(jq -r .logout_deleted $r)" true
[[ ! -e $BWCUI_HOME/touchid.json ]] && ok "no touchid.json left" || bad "touchid.json left behind"

print -- "\n$pass passed, $fail failed"
(( fail == 0 ))
