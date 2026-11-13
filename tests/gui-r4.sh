#!/bin/zsh
# Window checks for times in the Mac's own zone and for background sync:
# the real GUI code in the headless harness (mode "r4") on items this script
# creates on the live test Vaultwarden, renames or deletes on the harness's
# cue, and purges afterwards.
#
#   SECRETSPEC_REASON="bitwarden-cui GUI r4" secretspec run --profile default -- tests/gui-r4.sh
#
# BWCUI / HARNESS=<path> test those binaries instead of building.
set -uo pipefail
root=${0:A:h:h}
tmp=$root/tmp/gui-r4; rm -rf $tmp; mkdir -p $tmp/out
if [[ -z ${HARNESS:-} ]]; then (cd $root && zig build && zig build cli -Doptimize=ReleaseSafe) || exit 1; fi
cui=${BWCUI:-$root/zig-out/bin/bwcui}
harness=${HARNESS:-$root/zig-out/bin/bwcui-harness}
export BWCUI_HOME=$tmp/bwcui BWCUI_PASSWORD=$BWCUI_TEST_PASSWORD
pass=0; fail=0
ok()  { pass=$((pass+1)); print -r -- "ok   $1" }
bad() { fail=$((fail+1)); print -r -- "FAIL $1"; [[ -n ${2:-} ]] && print -r -- "$2" | head -20 }
eqv() { [[ $2 == $3 ]] && ok "$1" || bad "$1" "got:  $2"$'\n'"want: $3" }

marker="gui-r4 fixture"
sweep() { for id in $($cui dump-cached 2>/dev/null | jq -r --arg m "$marker" '.[] | select((.notes // "") | startswith($m)) | .id'); do $cui delete $id --permanent >/dev/null 2>&1; done }
$cui login "$BWCUI_TEST_SERVER" "$BWCUI_TEST_EMAIL" >/dev/null || { print -- "FAIL login"; exit 1 }
trap 'sweep; kill $hpid 2>/dev/null' EXIT
sweep
mk() { print -r -- $1 | $cui create }
mk "$(jq -nc --arg m "$marker" '{type:1,name:"r4 time",notes:$m,login:{username:"t",password:"now"},passwordHistory:[{lastUsedDate:"2025-07-04T23:50:00.000Z",password:"old"}]}')" >/dev/null || bad "create r4 time"
keep=$(mk "$(jq -nc --arg m "$marker" '{type:2,name:"r4 keep",notes:$m,secureNote:{type:0}}')") || bad "create r4 keep"
gone=$(mk "$(jq -nc --arg m "$marker" '{type:2,name:"r4 gone",notes:$m,secureNote:{type:0}}')") || bad "create r4 gone"
$cui sync >/dev/null

# the harness starts in Kathmandu (UTC+05:45) and moves to St. John's
# (UTC-03:30, -02:30 in summer) while the window is open
printf %s "$BWCUI_TEST_PASSWORD" | TZ=Asia/Kathmandu $harness r4 $tmp/out 2>$tmp/harness.log & hpid=$!
wait_file() { local i; for i in {1..1200}; do [[ -e $1 ]] && return 0; kill -0 $hpid 2>/dev/null || return 1; sleep 0.1; done; return 1 }
if wait_file $tmp/out/ready-rename; then
  print -r -- '{"name":"r4 keep renamed"}' | $cui edit $keep >/dev/null && touch $tmp/out/renamed
fi
if wait_file $tmp/out/ready-delete; then
  $cui delete $gone >/dev/null && touch $tmp/out/deleted
fi
wait $hpid || { bad "harness r4" "$(tail -20 $tmp/harness.log)"; print -- "\n$pass passed, $fail failed"; exit 1 }
r=$tmp/out/r4.json

# ---- times: the minute and hour of the zone, in the 24- or 12-hour clock
# of the Mac's locale, the date's year, no "UTC"
local_time() {  # iso zone shown -> "ok" or what was expected
  python3 -I - "$1" "$2" "$3" <<'EOF'
import sys, datetime, zoneinfo
iso, zone, shown = sys.argv[1:4]
t = datetime.datetime.fromisoformat(iso.replace("Z", "+00:00")).astimezone(zoneinfo.ZoneInfo(zone))
h12 = t.hour % 12 or 12
forms = [f"{t.hour:02d}:{t.minute:02d}", f"{t.hour}:{t.minute:02d}", f"{h12}:{t.minute:02d}"]
good = any(f in shown for f in forms) and str(t.year) in shown and "UTC" not in shown
print("ok" if good else f"one of {forms} in {t.year}, no UTC")
EOF
}
for k in updated created history; do
  iso=$(jq -r .iso_$k $r); shown=$(jq -r .$k $r)
  eqv "time: $k ($iso) shows in Kathmandu time: '$shown'" "$(local_time $iso Asia/Kathmandu "$shown")" ok
done
iso=$(jq -r .iso_updated $r); shown=$(jq -r .updated_after_tz $r)
eqv "time: a zone change in System Settings shows at the next frame: '$shown'" "$(local_time $iso America/St_Johns "$shown")" ok

# ---- background sync
eqv "sync: unlock syncs once" "$(jq -r .unlock_syncs $r)" 1
eqv "sync: focus within 5 minutes of a sync does not sync" "$(jq -r .focus_in_gap $r)" 0
eqv "sync: focus 5 minutes after one syncs" "$(jq -r .focus_after_gap $r)" 1
eqv "sync: the change from elsewhere is listed" "$(jq -r .listed_renamed $r)" true
eqv "sync: the selection stays on the item" "$(jq -r .selection_kept $r)" true
eqv "sync: under its new name" "$(jq -r .selected_name $r)" "r4 keep renamed"
eqv "sync: no toast for a background sync" "$(jq -r .no_toast $r)" true
eqv "sync: it does not count as activity (auto-lock)" "$(jq -r .activity_untouched $r)" true
eqv "sync: 15 minutes without focus: none" "$(jq -r .key_not $r)" 0
eqv "sync: 15 minutes with focus: one" "$(jq -r .key_due $r)" 1
eqv "sync: 7.5 minutes with focus: none" "$(jq -r .key_early $r)" 0
eqv "sync: the status line after a good one" "$(jq -r .status_ok $r)" "Synced just now"
eqv "sync: unreachable server: the status line says so" "$(jq -r .status_failed $r)" "Sync failed"
eqv "sync: and no toast" "$(jq -r .fail_toasts $r)" 0
s=$(jq -r .sync_error $r); [[ -n $s ]] && ok "sync: the reason is kept for the tooltip ($s)" || bad "sync: no reason kept"
eqv "sync: Retry is offered" "$(jq -r .retry_shown $r)" true
eqv "sync: Retry clears it" "$(jq -r .status_retried $r)" "Synced just now"
gs=$(jq -r .gone_selected $r); [[ $gs != "r4 gone" ]] && ok "sync: an item deleted elsewhere leaves the selection ('$gs')" || bad "sync: the deleted item is still selected"
eqv "sync: none while locked, focus or not" "$(jq -r .locked_syncs $r)" 0
eqv "sync: the worker stays idle while locked" "$(jq -r .locked_idle $r)" true

print -- "\n$pass passed, $fail failed"
(( fail == 0 ))
