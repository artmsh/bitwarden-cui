#!/bin/zsh
# Software frames drawn straight into the window's surfaces (vendor/cui
# patch) against a full render of every frame: the headless harness goes
# through every screen of the PBKDF2 test account in a hidden window,
# resizes it, and idles until the window releases its off-screen surfaces,
# with CUI_VERIFY_PRESENT=1 comparing the incremental result (and any buffer
# left on screen) with a full render, row by row.
#
#   SECRETSPEC_REASON="bitwarden-cui present check" secretspec run --profile default -- tests/present.sh
set -euo pipefail
root=${0:A:h:h}
tmp=$root/tmp/present; rm -rf $tmp; mkdir -p $tmp/out
export BWCUI_HOME=$tmp/bwcui
(cd $root && zig build && zig build cli -Doptimize=ReleaseSafe)
BWCUI_PASSWORD=$BWCUI_TEST_PASSWORD $root/zig-out/bin/bwcui login "$BWCUI_TEST_SERVER" "$BWCUI_TEST_EMAIL" >/dev/null
pass=0; fail=0
ok()  { pass=$((pass+1)); print -- "ok   $1" }
bad() { fail=$((fail+1)); print -- "FAIL $1"; [[ -n ${2:-} ]] && print -- "$2" | head -20 }
printf %s "$BWCUI_TEST_PASSWORD" | env -i HOME=$HOME PATH=$PATH BWCUI_HOME=$BWCUI_HOME CUI_VERIFY_PRESENT=1 \
  $root/zig-out/bin/bwcui-harness shots $tmp/out > $tmp/log 2>&1 && ok "harness went through every screen" || bad "harness" "$(grep -v 'cui ' $tmp/log | tail -5)"
last=$(grep "cui frame" $tmp/log | tail -1)
frames=$(sed -nE 's/^cui frame #([0-9]+).*/\1/p' <<<"$last")
shown=$(sed -nE 's/.*\(([0-9]+) shown,.*/\1/p' <<<"$last")
badn=$(sed -nE 's/.*, ([0-9]+) bad so far.*/\1/p' <<<"$last")
[[ ${frames:-0} -gt 200 && ${shown:-0} -gt 50 ]] && ok "$frames frames drawn, $shown put on screen" || bad "too few frames" "$last"
[[ $badn == 0 ]] && ok "every frame equals a full render, on and off screen" || bad "$badn frames differ" "$(grep 'cui frame' $tmp/log | grep -v ' 0 back rows, 0 front rows' | head -5)"
sizes=$(sed -nE 's/^cui frame #[0-9]+ \(([0-9]+x[0-9]+),.*/\1/p' $tmp/log | sort -u | wc -l | tr -d ' ')
[[ $sizes -ge 3 ]] && ok "window drawn at $sizes sizes" || bad "resize not exercised ($sizes sizes)"
idle=$(grep -c "cui idle: released" $tmp/log || true)
[[ $idle -ge 2 ]] && ok "off-screen surfaces released when idle ($idle times), frames after that checked" || bad "idle release not exercised ($idle)"
print -- "\n$pass passed, $fail failed"
[[ $fail == 0 ]]
