#!/bin/zsh
# The vault timeout in real time (about 2 minutes): Bitwarden counts it from
# the last key press, click or scroll in the app, not from system-wide
# idleness. The harness unlocks with a 1-minute timeout, scrolls the item
# list 40 s later, and expects no lock until 60 s after that scroll, then a
# lock within 2 s. Its input is synthetic, so the Mac's own idle counter
# says nothing about it either way.
#
#   SECRETSPEC_REASON="bitwarden-cui autolock" secretspec run --profile default -- tests/autolock.sh
set -euo pipefail
root=${0:A:h:h}
tmp=$root/tmp/autolock; rm -rf $tmp; mkdir -p $tmp/out
export BWCUI_HOME=$tmp/bwcui
(cd $root && zig build && zig build cli -Doptimize=ReleaseSafe)
BWCUI_PASSWORD=$BWCUI_TEST_PASSWORD $root/zig-out/bin/bwcui login "$BWCUI_TEST_SERVER" "$BWCUI_TEST_EMAIL" >/dev/null
idle() { ioreg -c IOHIDSystem | awk '/HIDIdleTime/ {printf "%.1f s", $NF/1e9; exit}' }
print -- "Mac idle before: $(idle)"
printf %s "$BWCUI_TEST_PASSWORD" | env -i HOME=$HOME PATH=$PATH BWCUI_HOME=$BWCUI_HOME \
  $root/zig-out/bin/bwcui-harness autolock $tmp/out 2>&1 | grep -v '^  0x' | tee $tmp/log
print -- "Mac idle after: $(idle)"
grep -q "^autolock: ok" $tmp/log
