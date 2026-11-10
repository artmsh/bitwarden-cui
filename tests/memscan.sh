#!/bin/zsh
# Secrets left in memory: the GUI (headless harness) types the master
# password, unlocks the PBKDF2 test account (organization + RSA key), shows
# an item password, locks, and scans its own memory for the master password,
# master/stretched/user/organization keys, the RSA private exponent and the
# session tokens. Positive controls first: what must be there while unlocked.
#
#   SECRETSPEC_REASON="bitwarden-cui memscan" secretspec run --profile default -- tests/memscan.sh
set -euo pipefail
root=${0:A:h:h}
tmp=$root/tmp/memscan; rm -rf $tmp; mkdir -p $tmp/out
export BWCUI_HOME=$tmp/bwcui BWCUI_PASSWORD=$BWCUI_TEST_PASSWORD
(cd $root && zig build && zig build cli -Doptimize=ReleaseSafe)
$root/zig-out/bin/bwcui login "$BWCUI_TEST_SERVER" "$BWCUI_TEST_EMAIL" >/dev/null
unset BWCUI_PASSWORD
# a clean environment: secretspec exports the password, and a copy in the
# harness's own environment block would be counted as the app's
printf %s "$BWCUI_TEST_PASSWORD" | env -i HOME=$HOME PATH=$PATH BWCUI_HOME=$BWCUI_HOME HARNESS_EXPECT_ORG=1 \
  $root/zig-out/bin/bwcui-harness memscan $tmp/out 2>&1 | grep -v '^  0x'
