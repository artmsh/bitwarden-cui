#!/bin/zsh
# The sidebar with many folders: the real GUI code in the headless harness
# (mode "sidebar") on the test account with FOLDERS (default 300) extra
# folders, created through the API and removed on exit.
#
#   SECRETSPEC_REASON="bitwarden-cui GUI sidebar" secretspec run --profile default -- tests/gui-sidebar.sh
#
# BWCUI / HARNESS=<path> test those binaries instead of building.
set -uo pipefail
root=${0:A:h:h}
tmp=$root/tmp/gui-sidebar; rm -rf $tmp; mkdir -p $tmp/out
if [[ -z ${HARNESS:-} ]]; then (cd $root && zig build && zig build cli -Doptimize=ReleaseSafe) || exit 1; fi
cui=${BWCUI:-$root/zig-out/bin/bwcui}
harness=${HARNESS:-$root/zig-out/bin/bwcui-harness}
export BWCUI_HOME=$tmp/bwcui BWCUI_PASSWORD=$BWCUI_TEST_PASSWORD
pass=0; fail=0
ok()  { pass=$((pass+1)); print -r -- "ok   $1" }
bad() { fail=$((fail+1)); print -r -- "FAIL $1"; [[ -n ${2:-} ]] && print -r -- "$2" | head -20 }
eqv() { [[ $2 == $3 ]] && ok "$1" || bad "$1" "got:  $2"$'\n'"want: $3" }

n=${FOLDERS:-300}
prefix="gui-sidebar"
folders() { python3 -I $root/tests/fixtures/folders.py "$BWCUI_TEST_SERVER" "$BWCUI_TEST_EMAIL" "$BWCUI_TEST_PASSWORD" "$@" }
trap 'folders remove $prefix >/dev/null' EXIT
folders remove $prefix >/dev/null
folders create $prefix $n || { bad "create $n folders"; exit 1 }
$cui login "$BWCUI_TEST_SERVER" "$BWCUI_TEST_EMAIL" >/dev/null || { print -- "FAIL login"; exit 1 }
if ! printf %s "$BWCUI_TEST_PASSWORD" | $harness sidebar $tmp/out 2>$tmp/harness.log; then
  bad "harness sidebar" "$(tail -20 $tmp/harness.log)"; print -- "\n$pass passed, $fail failed"; exit 1
fi
r=$tmp/out/sidebar.json
nf=$(jq -r .folders $r); (( nf >= n )) && ok "sidebar: $nf folders loaded" || bad "sidebar: only $nf folders"
eqv "sidebar: All items on screen at the top" "$(jq -r .top_all $r)" true
eqv "sidebar: Trash below, out of view" "$(jq -r .trash_at_start $r)" false
eqv "sidebar: the status line on screen" "$(jq -r .status_at_start $r)" true
eqv "sidebar: scrolling reaches Trash, above the status line" "$(jq -r .trash_reached $r)" true
eqv "sidebar: the status line does not move" "$(jq -r .status_still $r)" true
eqv "sidebar: no scrolling past the end" "$(jq -r .no_overscroll $r)" true
eqv "sidebar: the last folder is reachable" "$(jq -r .last_reached $r)" true
eqv "sidebar: clicking it filters by it" "$(jq -r .filtered $r)" true
eqv "sidebar: a sync keeps the scroll position" "$(jq -r .scroll_kept $r)" true
eqv "sidebar: and the filter" "$(jq -r .still_filtered $r)" true
eqv "sidebar: a long folder name stays inside the sidebar (width $(jq -r .long_w $r))" "$(jq -r .long_fits $r)" true
eqv "sidebar: scrolling back reaches All items" "$(jq -r .top_back $r)" true
eqv "sidebar: the Folders dialog reaches its last folder" "$(jq -r .dialog_last $r)" true
us=$(jq -r .frame_us $r); (( us < 16000 )) && ok "sidebar: a frame takes ${us} µs (debug build)" || bad "sidebar: a frame takes ${us} µs"
print -- "(screenshots: $tmp/out/sb-*.png)"

print -- "\n$pass passed, $fail failed"
(( fail == 0 ))
