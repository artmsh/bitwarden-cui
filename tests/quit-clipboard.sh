#!/bin/zsh
# A secret copied less than the clear delay (30 s) before quitting must not
# outlive the app: quit through -[NSApplication terminate:] (Cmd-Q, Dock,
# logout) and SIGTERM/SIGINT both clear it. Private named pasteboards only.
set -euo pipefail
root=${0:A:h:h}
tmp=$root/tmp/quit-clipboard; rm -rf $tmp; mkdir -p $tmp
sdk=$(xcrun --show-sdk-path)
xcrun clang -fobjc-arc -Wall -Wextra -isysroot $sdk -I$root/src/platform \
  $root/tests/c/quit_clipboard.m $root/src/platform/macos.m -o $tmp/quit_clipboard \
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

print -- "\n$pass passed, $fail failed"
[[ $fail == 0 ]]
