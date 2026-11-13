#!/bin/zsh
# Window checks for the findings of qa/reports/000-FINAL-QA-REPORT.md and of
# round 2 (qa/reports/r2/000-ROUND2-REPORT.md, R2-*): the
# real GUI code in the headless harness (mode "regress"), on items this
# script creates on the live test Vaultwarden and purges afterwards; the
# official `bw` CLI is the oracle for what reached the server.
#
#   SECRETSPEC_REASON="bitwarden-cui GUI regress" secretspec run --profile default -- tests/gui-regress.sh
#
# BWCUI / HARNESS=<path> test those binaries instead of building.
set -uo pipefail
root=${0:A:h:h}
tmp=$root/tmp/gui-regress; rm -rf $tmp; mkdir -p $tmp/out
if [[ -z ${HARNESS:-} ]]; then (cd $root && zig build && zig build cli -Doptimize=ReleaseSafe) || exit 1; fi
cui=${BWCUI:-$root/zig-out/bin/bwcui}
harness=${HARNESS:-$root/zig-out/bin/bwcui-harness}
export BITWARDENCLI_APPDATA_DIR=$root/tmp/bw-home NODE_EXTRA_CA_CERTS=$root/tests/fixtures/home-ca.pem
export BWCUI_HOME=$tmp/bwcui BWCUI_PASSWORD=$BWCUI_TEST_PASSWORD
pass=0; fail=0
ok()  { pass=$((pass+1)); print -r -- "ok   $1" }
bad() { fail=$((fail+1)); print -r -- "FAIL $1"; [[ -n ${2:-} ]] && print -r -- "$2" | head -20 }
eqv() { [[ $2 == $3 ]] && ok "$1" || bad "$1" "got:  $2"$'\n'"want: $3" }

bw logout >/dev/null 2>&1 || true
bw config server "$BWCUI_TEST_SERVER" >/dev/null
export BW_SESSION=$(bw login "$BWCUI_TEST_EMAIL" "$BWCUI_TEST_PASSWORD" --raw)
$cui login "$BWCUI_TEST_SERVER" "$BWCUI_TEST_EMAIL" >/dev/null || { print -- "FAIL login"; exit 1 }
created=()
cleanup() {
  for id in $created; do $cui delete $id --permanent >/dev/null 2>&1 || print -- "WARN: could not purge $id"; done
  # what the harness itself created (regress:paste)
  for id in $($cui dump-cached 2>/dev/null | jq -r '.[] | select(.name | startswith("regress:")) | .id'); do $cui delete $id --permanent >/dev/null 2>&1; done
  bw logout >/dev/null 2>&1 || true
}
trap cleanup EXIT
mk() { local id; id=$(print -r -- $1 | $cui create) && created+=($id) && print -r -- $id }
# leftovers of an interrupted earlier run
for id in $($cui dump-cached | jq -r '.[] | select(.name | startswith("regress:")) | .id'); do $cui delete $id --permanent >/dev/null; done

# an item past every limit the editor used to have: 18 websites (16), 26
# fields (24), a 1500-character password (1023), a 3000-character field
# value (2047), 7000 characters of notes
long_pw=$(python3 -I -c 'print("P"*1499 + "!")')
over=$(python3 -I - "$long_pw" <<'EOF'
import json, sys
print(json.dumps({"type": 1, "name": "regress:overcap", "notes": "N" * 7000,
  "login": {"username": "overcap-user", "password": sys.argv[1],
            "uris": [{"uri": f"https://over.example/site/{i}", "match": None} for i in range(18)]},
  "fields": [{"name": f"field {i}", "value": ("V" * 3000 if i == 0 else f"value {i}"), "type": 0} for i in range(26)]}))
EOF
)
oid=$(mk "$over")
long_name="regress:hdr L$(printf 'o%.0s' {1..198})ng name"
mk "$(jq -nc --arg n "$long_name" '{type:1,name:$n,login:{username:"u"}}')" >/dev/null
mk '{"type":1,"name":"regress:hdr\nsecond line\ttab","login":{"username":"u"}}' >/dev/null
rid=$(mk '{"type":1,"name":"regress:race","login":{"username":"before","password":"p"}}')
# 20 fields, text and hidden by turns, each with its own value
mk "$(jq -nc '{type:1,name:"regress:fields20",login:{username:"f"},fields:[range(20) | {name:"fld\(.)",value:"val-\(.)",type:(. % 2)}]}')" >/dev/null
mk '{"type":1,"name":"regress:rp-history","reprompt":1,"login":{"username":"rp","password":"rp-NEW"},"passwordHistory":[{"password":"rp-OLD-1"}]}' >/dev/null
mk '{"type":1,"name":"regress:Pässwörd","login":{"username":"umlaut"}}' >/dev/null
bw sync >/dev/null
before=$(bw get item $oid)

# the race: when the harness has the race item open in its editor, change
# the item through bw, then let the harness save its stale copy
(
  for i in {1..6000}; do [[ -f $tmp/out/race-ready ]] && break; sleep 0.1; done
  cur=$(bw get item $rid)
  bw edit item $rid "$(jq -c '.login.username="set by bw"' <<<"$cur" | bw encode)" >/dev/null
  touch $tmp/out/race-done
) &
racer=$!

if ! printf %s "$BWCUI_TEST_PASSWORD" | $harness regress $tmp/out 2>$tmp/harness.log; then
  bad "harness regress" "$(tail -20 $tmp/harness.log)"
  kill $racer 2>/dev/null
  print -- "\n$pass passed, $fail failed"; exit 1
fi
wait $racer
r=$tmp/out/regress.json

# M6, gui/003, p3: Edit and trash on screen whatever the name
n=$(jq '.headers | length' $r)
eqv "M6: both odd-name items found" "$n" 2
for i in $(seq 0 $((n - 1))); do
  eqv "M6: Edit on screen ($(jq -r ".headers[$i].name" $r | head -c 30)…)" "$(jq -r ".headers[$i].edit" $r)" true
  eqv "M6: trash on screen ($(jq -r ".headers[$i].name" $r | head -c 30)…)" "$(jq -r ".headers[$i].delete" $r)" true
done

# (found while fixing M6) a very long unbreakable value does not push the row buttons away
eqv "M6: rows of an item with 3000-character values keep their buttons on screen" "$(jq -r .long_value_rows_on_screen $r)" true

# m1: lock clears the copied secret
eqv "m1: the password was copied" "$(jq -r '.copied_password_len > 0' $r)" true
eqv "m1: nothing left on the pasteboard after ⌘L" "$(jq -r .clipboard_after_lock $r)" ""

# m3: Escape and unsaved changes
eqv "m3: ⌘N opens the editor" "$(jq -r .new_editor_opened $r)" true
eqv "m3: an untouched new item is not 'unsaved'" "$(jq -r '.new_editor_unsaved // false' $r)" false
eqv "m3: Escape closes an unchanged editor" "$(jq -r .esc_closes_unchanged $r)" true
eqv "m3: typed changes are 'unsaved' (quit is refused)" "$(jq -r .dirty_unsaved $r)" true
eqv "m3: Escape with changes keeps the editor open" "$(jq -r .esc_with_changes_keeps_open $r)" true
[[ $(jq -r .esc_with_changes_message $r) == *unsaved* ]] && ok "m3: and says why" || bad "m3: no unsaved-changes message" "$(jq -r .esc_with_changes_message $r)"
eqv "m3: a second Escape discards" "$(jq -r .second_esc_discards $r)" true

# M1: an over-capacity item survives an edit in the window
eqv "M1: saved (editor closed)" "$(jq -r .overcap_saved $r)" true
bw sync >/dev/null
after=$(bw get item $oid)
# (the username typed before the discarding Escape was never saved: the saved one is from the M1 edit)
eqv "M1: username changed" "$(jq -r .login.username <<<"$after")" "overcap-user-2"
eqv "M1: all 18 websites kept" "$(jq '.login.uris | length' <<<"$after")" 18
eqv "M1: website order kept" "$(jq -c '[.login.uris[].uri]' <<<"$after")" "$(jq -c '[.login.uris[].uri]' <<<"$before")"
eqv "M1: all 26 fields kept" "$(jq '.fields | length' <<<"$after")" 26
eqv "M1: 3000-character field value kept" "$(jq -r '.fields[0].value | length' <<<"$after")" 3000
eqv "M1: 1500-character password kept" "$(jq -r '.login.password' <<<"$after")" "$long_pw"
eqv "M1: 7000-character notes kept" "$(jq -r '.notes' <<<"$after" | tr -d '\n' | wc -c | tr -d ' ')" 7000
eqv "M1: nothing pushed to password history" "$(jq '.passwordHistory // [] | length' <<<"$after")" 0

# m5: the stale save is refused, the other client's write survives
eqv "m5: the editor stays open" "$(jq -r .race_editor_open $r)" true
[[ $(jq -r .race_error $r) == *"changed elsewhere"* ]] && ok "m5: and says the item changed" || bad "m5: no conflict message" "$(jq -r .race_error $r)"
eqv "m5: the other client's change survives" "$(bw get item $rid | jq -r .login.username)" "set by bw"

# R2-13: after the refused save, on a 760-point window, Save and the way out are reachable
eqv "R2-13: Save on screen after the conflict" "$(jq -r .race_save_on_screen $r)" true
eqv "R2-13: Discard and reload offered" "$(jq -r .race_reload_on_screen $r)" true
eqv "R2-13: reload opens the item again" "$(jq -r .reload_open $r)" true
eqv "R2-13: with the other client's version" "$(jq -r .reload_username $r)" "set by bw"

# R2-01: fields past the 16th copy their own value
for i in 15 16 17 18 19; do
  eqv "R2-01: Copy on fld$i" "$(jq -r --arg f fld$i '.field_copies[] | select(.field==$f) | .got' $r)" "val-$i"
done

# R2-02: an old password is a secret like the current one
eqv "R2-02: history Copy is on screen" "$(jq -r .history_copy_on_screen $r)" true
eqv "R2-02: history Copy asks for the master password" "$(jq -r .history_copy_reprompt $r)" true
eqv "R2-02: nothing copied before the master password" "$(jq -r .history_copy_clipboard $r)" ""

# R2-06: the name field has the keyboard on every new item
eqv "R2-06: typed text lands in Name on three ⌘N in a row" "$(jq -c .autofocus $r)" '["autofocus 0","autofocus 1","autofocus 2"]'

# R2-03: Esc closes only the top layer
eqv "R2-03: Esc on an open select keeps the editor" "$(jq -r .esc_select_editor_open $r)" true
eqv "R2-03: the generator opened" "$(jq -r .generator_opened $r)" true
eqv "R2-03: Esc closes the generator" "$(jq -r .esc_generator_closed $r)" true
eqv "R2-03: and only the generator" "$(jq -r .esc_generator_editor_open $r)" true
eqv "R2-03: with changes, that Esc keeps the editor" "$(jq -r .esc_generator_dirty_open $r)" true
eqv "R2-03: and does not arm the discard" "$(jq -r .esc_generator_dirty_armed $r)" false

# R2-04: more changes after the warning need a new warning
eqv "R2-04: Esc with changes warns" "$(jq -r .esc_armed $r)" true
eqv "R2-04: after more typing, one Esc does not discard" "$(jq -r .esc_after_more_edits_open $r)" true
eqv "R2-04: a second Esc then does" "$(jq -r .esc_then_discarded $r)" true

# R2-07: a long paste into a new item is kept whole
eqv "R2-07: 3000 characters pasted into the field" "$(jq -r .pasted_len $r)" 3000
eqv "R2-07: saved" "$(jq -r .paste_saved $r)" true
pid=$($cui dump | jq -r '.[] | select(.name=="regress:paste") | .id' | head -1)
bw sync >/dev/null
eqv "R2-07: the server has all 3000 (bw)" "$(bw get item $pid 2>/dev/null | jq -r '.login.password | length')" 3000
eqv "R2-07: ending in the last character" "$(bw get item $pid 2>/dev/null | jq -r '.login.password[-1:]')" '!'

# R2-09: search ignores case beyond ASCII
eqv "R2-09: PÄSSW finds Pässwörd" "$(jq -r .search_upper $r)" true
eqv "R2-09: pässw finds Pässwörd" "$(jq -r .search_lower $r)" true

# R2-05: a lock that drops unsaved changes says so
eqv "R2-05: ⌘L locks with the editor open" "$(jq -r .lock_from_editor $r)" true
eqv "R2-05: the lock noted the dropped changes" "$(jq -r .lock_note_flag $r)" true
eqv "R2-05: the lock screen shows it" "$(jq -r .lock_note_shown $r)" true
eqv "R2-05: the note goes after unlock" "$(jq -r .lock_note_cleared $r)" true

print -- "\n$pass passed, $fail failed"
(( fail == 0 ))
