#!/bin/zsh
# A secret copied less than the clear delay (30 s) before quitting must not
# outlive the app: quit through -[NSApplication terminate:] (Cmd-Q, Dock,
# logout) and SIGTERM/SIGINT both clear it. Private named pasteboards only.
set -uo pipefail
root=${0:A:h:h}
tmp=$root/tmp/quit-clipboard; rm -rf $tmp; mkdir -p $tmp
sdk=$(xcrun --show-sdk-path)
xcrun clang -fobjc-arc -Wall -Wextra -isysroot $sdk -I$root/src/platform \
  $root/tests/c/quit_clipboard.m ${PLATFORM_M:-$root/src/platform/macos.m} -o $tmp/quit_clipboard \
  -framework AppKit -framework AuthenticationServices -framework Carbon -framework CoreText
t=$tmp/quit_clipboard
pass=0; fail=0
check() { # name, board, expected
  local got=$($t read $2)
  [[ $got == $3 ]] && { pass=$((pass+1)); print -- "ok   $1" } || { fail=$((fail+1)); print -- "FAIL $1: board holds '$got'" }
}
b=local.bwcui.test.quit.$$
$t copy-then-quit $b >$tmp/quit.log
check "Cmd-Q path (terminate:) clears the copied secret" $b "(empty)"

for sig in TERM INT; do
  b=local.bwcui.test.$sig.$$
  $t copy-then-wait $b >$tmp/$sig.log & pid=$!
  for i in {1..50}; do [[ -s $tmp/$sig.log ]] && break; sleep 0.1; done
  check "SIG$sig control: the secret is on the board while running" $b "quit-test-s3cret"
  kill -$sig $pid
  # (a background job of a script starts with SIGINT ignored: without the
  # app's own handling it would never exit)
  for i in {1..50}; do kill -0 $pid 2>/dev/null || break; sleep 0.1; done
  if kill -0 $pid 2>/dev/null; then
    fail=$((fail+1)); print -- "FAIL SIG$sig: still running 5 s later"; kill -KILL $pid
  fi
  wait $pid 2>/dev/null || true
  check "SIG$sig clears the copied secret" $b "(empty)"
done

# a signal ends the app even with unsaved changes in the item window (Cmd-Q
# and the close button wait for them; kill, killall, Ctrl-C do not)
for sig in TERM INT HUP; do
  b=local.bwcui.test.unsaved$sig.$$
  $t unsaved-then-wait $b >$tmp/u$sig.log & pid=$!
  for i in {1..50}; do [[ -s $tmp/u$sig.log ]] && break; sleep 0.1; done
  kill -$sig $pid
  for i in {1..50}; do kill -0 $pid 2>/dev/null || break; sleep 0.1; done
  if kill -0 $pid 2>/dev/null; then
    fail=$((fail+1)); print -- "FAIL SIG$sig with unsaved changes: still running 5 s later"; kill -KILL $pid
  else
    pass=$((pass+1)); print -- "ok   SIG$sig with unsaved changes ends the app"
  fi
  wait $pid 2>/dev/null || true
  check "SIG$sig with unsaved changes clears the copied secret" $b "(empty)"
done

# lock (Cmd-L, the vault timeout, sleep) takes a copied secret off the board,
# whatever the clear delay; something another app copied since stays
for delay in 30 0; do
  b=local.bwcui.test.lock$delay.$$
  got=$($t copy-then-lock $b $delay 2>&1 | tail -1)
  [[ $got == "(empty)" ]] && { pass=$((pass+1)); print -- "ok   lock clears the copied secret (clear after: ${delay}s)" } || { fail=$((fail+1)); print -- "FAIL lock (clear after ${delay}s) left '$got'" }
done
b=local.bwcui.test.lockforeign.$$
got=$($t foreign-then-lock $b 2>&1 | tail -1)
[[ $got == "copied by another app" ]] && { pass=$((pass+1)); print -- "ok   lock leaves another app's copy alone" } || { fail=$((fail+1)); print -- "FAIL lock replaced another app's copy: '$got'" }

# unsaved changes in the item window: Cmd-Q and the close button are refused
out=$($t guard-quit local.bwcui.test.guard.$$ 2>&1); rc=$?
for want in "after terminate: alive, blocked=1" "after close: visible=1, blocked=1"; do
  [[ $out == *$want* ]] && { pass=$((pass+1)); print -- "ok   unsaved changes: $want" } || { fail=$((fail+1)); print -- "FAIL unsaved changes: expected '$want'"; print -- "$out" }
done
[[ $rc == 0 && $out != *"not reached"* ]] && { pass=$((pass+1)); print -- "ok   without unsaved changes Cmd-Q quits" } || { fail=$((fail+1)); print -- "FAIL quit without unsaved changes (rc $rc)" }

print -- "\n$pass passed, $fail failed"
[[ $fail == 0 ]]
