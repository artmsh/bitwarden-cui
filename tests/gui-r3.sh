#!/bin/zsh
# Window checks for round 3 of QA (qa/reports/r3/000-ROUND3-REPORT.md,
# R3-*): the real GUI code in the headless harness (mode "r3"), on items this
# script creates on the live test Vaultwarden and purges afterwards; the
# official `bw` CLI is the oracle for what reached the server.
#
#   SECRETSPEC_REASON="bitwarden-cui GUI r3" secretspec run --profile default -- tests/gui-r3.sh
#
# BWCUI / HARNESS=<path> test those binaries instead of building.
set -uo pipefail
root=${0:A:h:h}
tmp=$root/tmp/gui-r3; rm -rf $tmp; mkdir -p $tmp/out
if [[ -z ${HARNESS:-} ]]; then (cd $root && zig build && zig build cli -Doptimize=ReleaseSafe) || exit 1; fi
cui=${BWCUI:-$root/zig-out/bin/bwcui}
harness=${HARNESS:-$root/zig-out/bin/bwcui-harness}
export BITWARDENCLI_APPDATA_DIR=$root/tmp/bw-home NODE_EXTRA_CA_CERTS=$root/tests/fixtures/home-ca.pem
export BWCUI_HOME=$tmp/bwcui BWCUI_PASSWORD=$BWCUI_TEST_PASSWORD
pass=0; fail=0
ok()  { pass=$((pass+1)); print -r -- "ok   $1" }
bad() { fail=$((fail+1)); print -r -- "FAIL $1"; [[ -n ${2:-} ]] && print -r -- "$2" | head -20 }
eqv() { [[ $2 == $3 ]] && ok "$1" || bad "$1" "got:  $2"$'\n'"want: $3" }
yes() { [[ $2 == true ]] && ok "$1" || bad "$1" "${3:-}" }

marker="gui-r3 fixture"
sweep() { for id in $($cui dump-cached 2>/dev/null | jq -r --arg m "$marker" '.[] | select((.notes // "") | startswith($m)) | .id'); do $cui delete $id --permanent >/dev/null 2>&1; done }
bw logout >/dev/null 2>&1 || true
bw config server "$BWCUI_TEST_SERVER" >/dev/null
export BW_SESSION=$(bw login "$BWCUI_TEST_EMAIL" "$BWCUI_TEST_PASSWORD" --raw)
$cui login "$BWCUI_TEST_SERVER" "$BWCUI_TEST_EMAIL" >/dev/null || { print -- "FAIL login"; exit 1 }
trap 'sweep; bw logout >/dev/null 2>&1 || true' EXIT
sweep
mk() { print -r -- $1 | $cui create }

# ---- R3-03 samples: one item per script, the name only that script
nfd=$(python3 -I -c 'import unicodedata; print(unicodedata.normalize("NFD", "Résumé"))')
glyphs=(
  "Hello"
  "Привет"
  "Ελληνικά"
  "Բարեւ"
  "עברית"
  "العربية"
  "ภาษาไทย"
  "हिन्दी"
  "ȘȚƠǄ"
  "Résumé"
  "$nfd"
  "😀🔑"
  "abc עברית xyz"
)
for g in $glyphs; do mk "$(jq -nc --arg n "$g" --arg m "$marker" '{type:2,name:$n,notes:$m,secureNote:{type:0}}')" >/dev/null || bad "create $g"; done
print -rl -- $glyphs > $tmp/out/glyphs.txt
# ---- R3-04: names to find whatever the case and normalization
nfd_cafe=$(python3 -I -c 'import unicodedata; print(unicodedata.normalize("NFD", "r3s Café Résumé"))')
snames=("r3s Șoseaua Ținutului" "r3s Ơn Trời Việt" "r3s ΪΑΣΩΝ Ϋ" "r3s Ǆungla ǅ" "$nfd_cafe" "r3s Pässwörd")
for g in $snames; do mk "$(jq -nc --arg n "$g" --arg m "$marker" '{type:2,name:$n,notes:$m,secureNote:{type:0}}')" >/dev/null || bad "create $g"; done
{
  print -r -- $'șosea\tr3s Șoseaua Ținutului'
  print -r -- $'ȘOSEA\tr3s Șoseaua Ținutului'
  print -r -- $'ơn trời\tr3s Ơn Trời Việt'
  print -r -- $'ϊασων\tr3s ΪΑΣΩΝ Ϋ'
  print -r -- $'ϋ\tr3s ΪΑΣΩΝ Ϋ'
  print -r -- $'ǆungla\tr3s Ǆungla ǅ'
  print -r -- "café"$'\t'"$nfd_cafe"
  print -r -- "$(python3 -I -c 'import unicodedata; print(unicodedata.normalize("NFD", "RÉSUMÉ"))')"$'\t'"$nfd_cafe"
  print -r -- $'PÄSSW\tr3s Pässwörd'
} > $tmp/out/searches.txt

# ---- R3-05: cards with a brand
amex=$(mk "$(jq -nc --arg m "$marker" '{type:3,name:"r3:amex",notes:$m,card:{cardholderName:"A",brand:"Amex",number:"378282246310005"}}')") || bad "create r3:amex"
visa=$(mk "$(jq -nc --arg m "$marker" '{type:3,name:"r3:visa",notes:$m,card:{cardholderName:"V",brand:"Visa",number:"4111111111111111"}}')") || bad "create r3:visa"

# ---- R3-07: items deleted elsewhere while open in the editor
purged=$(mk "$(jq -nc --arg m "$marker" '{type:1,name:"r3:purged",notes:$m,login:{username:"p"}}')") || bad "create r3:purged"
trashed=$(mk "$(jq -nc --arg m "$marker" '{type:1,name:"r3:trashed",notes:$m,login:{username:"t"}}')") || bad "create r3:trashed"

# ---- R3-06: an item edited while the session ends
exp=$(mk "$(jq -nc --arg m "$marker" '{type:1,name:"r3:expire",notes:$m,login:{username:"expire-user",password:"p"}}')") || bad "create r3:expire"

# ---- R3-01: a re-prompted secure note
mk "$(jq -nc --arg m "$marker" '{type:2,name:"r3:rp-note",reprompt:1,notes:($m + ": r3-RP-NOTE-SECRET"),secureNote:{type:0}}')" >/dev/null || bad "create r3:rp-note"
# ---- R3-02: an item whose secrets the harness treats as hidden by the organization
hid=$(mk "$(jq -nc --arg m "$marker" '{type:1,name:"r3:hide",notes:$m,login:{username:"hide-user",password:"HIDE-PW-SECRET",totp:"JBSWY3DPEHPK3PXP"},fields:[{name:"pin",value:"HIDDEN-PIN",type:1},{name:"plain",value:"visible",type:0}]}')") || bad "create r3:hide"
bw sync >/dev/null

bw sync >/dev/null
(
  for k in 0 1; do
    for i in {1..6000}; do [[ -f $tmp/out/gone$k-ready ]] && break; sleep 0.1; done
    [[ -f $tmp/out/gone$k-ready ]] || exit
    if (( k == 0 )); then bw delete item $purged --permanent >/dev/null; else bw delete item $trashed >/dev/null; fi
    touch $tmp/out/gone$k-done
  done
) &
deleter=$!

if ! printf %s "$BWCUI_TEST_PASSWORD" | $harness r3 $tmp/out 2>$tmp/harness.log; then
  bad "harness r3" "$(tail -20 $tmp/harness.log)"
  # ---- R3-04
for i in {0..$(( $(jq '.searches | length' $r) - 1 ))}; do
  eqv "R3-04: '$(jq -r ".searches[$i].query" $r)' finds '$(jq -r ".searches[$i].name" $r)'" "$(jq -r ".searches[$i].found" $r)" true
done

# ---- R3-05
eqv "R3-05: a card stored as 'Amex' opens as American Express" "$(jq -r .amex_label $r)" "American Express"
eqv "R3-05: American Express chosen in the window" "$(jq -r .visa_changed_to $r)" "American Express"
eqv "R3-05: and saved" "$(jq -r .visa_saved $r)" true
eqv "R3-05: is stored as Bitwarden stores it" "$(bw sync >/dev/null; bw get item $visa | jq -r .card.brand)" "Amex"
eqv "R3-05: the untouched Amex card keeps its value" "$(bw get item $amex | jq -r .card.brand)" "Amex"

# ---- R3-02
eqv "R3-02: the editor did not decrypt the hidden password" "$(jq -r .hide_password $r)" ""
eqv "R3-02: nor the authenticator key" "$(jq -r .hide_totp $r)" ""
eqv "R3-02: nor the hidden field" "$(jq -r '.hide_custom | map(select(. == "HIDDEN-PIN")) | length' $r)" 0
eqv "R3-02: no password generator over a hidden password" "$(jq -r .hide_generate $r)" false
eqv "R3-02: the change saved" "$(jq -r .hide_saved $r)" true "$(jq -r .hide_error $r)"
after=$(bw sync >/dev/null; bw get item $hid)
eqv "R3-02: username changed" "$(jq -r .login.username <<<"$after")" "hide-user-2"
eqv "R3-02: password kept" "$(jq -r .login.password <<<"$after")" "HIDE-PW-SECRET"
eqv "R3-02: authenticator key kept" "$(jq -r .login.totp <<<"$after")" "JBSWY3DPEHPK3PXP"
eqv "R3-02: fields kept" "$(jq -c '[.fields[] | [.name,.value,.type]]' <<<"$after")" '[["pin","HIDDEN-PIN",1],["plain","visible",0]]'
eqv "R3-02: nothing pushed to password history" "$(jq '.passwordHistory // [] | length' <<<"$after")" 0

# ---- R3-07
wait $deleter 2>/dev/null
eqv "R3-07: saving a purged item says so" "$(jq -r '.gone[0].err' $r)" "This item was deleted on another device."
eqv "R3-07: and offers to discard and reload" "$(jq -r '.gone[0].reload_offered' $r)" true
eqv "R3-07: which closes the editor" "$(jq -r '.gone[0].after_editor' $r)" false
eqv "R3-07: and leaves nothing selected" "$(jq -r '.gone[0].after_selected' $r)" false
eqv "R3-07: a trashed item's save offers to reload" "$(jq -r '.gone[1].reload_offered' $r)" true
eqv "R3-07: after reload it shows where it is: the trash" "$(jq -r '.gone[1].after_filter' $r)" trash
eqv "R3-07: and is listed there" "$(jq -r '.gone[1].listed' $r)" true
bw restore item $trashed >/dev/null 2>&1

# ---- R3-06
eqv "R3-06: a save on an expired session offers to log in again" "$(jq -r .expire_relogin_offered $r)" true
eqv "R3-06: over the vault" "$(jq -r .expire_screen $r)" vault
eqv "R3-06: the edit stays open" "$(jq -r .expire_editor_kept $r)" true
eqv "R3-06: the offline copy stays" "$(jq -r .expire_cache_kept $r)" true
eqv "R3-06: after the master password, the edit is still there" "$(jq -r .expire_after_editor $r)" true
eqv "R3-06: with what was typed" "$(jq -r .expire_after_username $r)" "expire-user-2"
eqv "R3-06: and saves" "$(jq -r .expire_saved $r)" true
eqv "R3-06: the server has it" "$(bw sync >/dev/null; bw get item $exp | jq -r .login.username)" "expire-user-2"
eqv "R3-06: a sync on an expired session offers to log in again" "$(jq -r .sync_relogin_offered $r)" true
eqv "R3-06: Log out there leads to the login screen" "$(jq -r .sync_cancel_screen $r)" login
eqv "R3-06: and keeps the offline copy" "$(jq -r .sync_cache_kept $r)" true

# ---- R3-01
eqv "R3-01: a re-prompted note is not shown before the master password" "$(jq -r .note_shown_before $r)" false
eqv "R3-01: its Copy is on screen" "$(jq -r .note_copy_on_screen $r)" true
eqv "R3-01: Copy asks for the master password" "$(jq -r .note_copy_reprompt $r)" true
eqv "R3-01: nothing copied before it" "$(jq -r .note_clip_before $r)" ""
eqv "R3-01: after it, the note is copied" "$(jq -r .note_clip_after $r)" "$marker: r3-RP-NOTE-SECRET"
eqv "R3-01: and shown" "$(jq -r .note_shown_after $r)" true

print -- "\n$pass passed, $fail failed"; exit 1
fi
r=$tmp/out/r3.json

# ---- R3-03: ink where the text is; no blank run wider than ~0.6 em
# (title 17 pt, search 13 pt); NFD draws like NFC
for i in {0..$(( ${#glyphs} - 1 ))}; do
  g=$(jq -r ".glyphs[$i].name" $r)
  cap=0.9; [[ $g == 😀* ]] && cap=1.3   # an emoji is about a square
  n=$(python3 -I -c 'import sys,unicodedata; print(sum(1 for ch in sys.argv[1] if not unicodedata.combining(ch) and ch != " "))' "$g")
  for where in title:17 search:13; do
    w=${where%%:*} sz=${where##*:}
    j=$(jq -c ".glyphs[$i].$w" $r)
    v=$(jq -r --argjson n $n --argjson sz $sz --argjson cap $cap '(.extent >= 0.3 * $sz * $n) and (.extent <= $cap * $sz * $n) and (.gap <= 0.6 * $sz) and (.cover >= 0.4)' <<<"$j")
    yes "R3-03: '$g' readable in the $w" $v "$j (chars $n)"
  done
done
nfc_i=$(( ${glyphs[(i)Résumé]} - 1 )); nfd_i=$(( ${glyphs[(i)$nfd]} - 1 ))
for w in title search; do
  v=$(jq -r "(.glyphs[$nfc_i].$w) as \$a | (.glyphs[$nfd_i].$w) as \$b | ((\$a.extent - \$b.extent) | fabs) <= 2 and ((\$a.sum - \$b.sum) | fabs) <= 0.12 * \$a.sum" $r)
  yes "R3-03: decomposed Résumé draws like the composed one in the $w" $v "$(jq -c "[.glyphs[$nfc_i].$w, .glyphs[$nfd_i].$w]" $r)"
done

# ---- R3-04
for i in {0..$(( $(jq '.searches | length' $r) - 1 ))}; do
  eqv "R3-04: '$(jq -r ".searches[$i].query" $r)' finds '$(jq -r ".searches[$i].name" $r)'" "$(jq -r ".searches[$i].found" $r)" true
done

# ---- R3-05
eqv "R3-05: a card stored as 'Amex' opens as American Express" "$(jq -r .amex_label $r)" "American Express"
eqv "R3-05: American Express chosen in the window" "$(jq -r .visa_changed_to $r)" "American Express"
eqv "R3-05: and saved" "$(jq -r .visa_saved $r)" true
eqv "R3-05: is stored as Bitwarden stores it" "$(bw sync >/dev/null; bw get item $visa | jq -r .card.brand)" "Amex"
eqv "R3-05: the untouched Amex card keeps its value" "$(bw get item $amex | jq -r .card.brand)" "Amex"

# ---- R3-02
eqv "R3-02: the editor did not decrypt the hidden password" "$(jq -r .hide_password $r)" ""
eqv "R3-02: nor the authenticator key" "$(jq -r .hide_totp $r)" ""
eqv "R3-02: nor the hidden field" "$(jq -r '.hide_custom | map(select(. == "HIDDEN-PIN")) | length' $r)" 0
eqv "R3-02: no password generator over a hidden password" "$(jq -r .hide_generate $r)" false
eqv "R3-02: the change saved" "$(jq -r .hide_saved $r)" true "$(jq -r .hide_error $r)"
after=$(bw sync >/dev/null; bw get item $hid)
eqv "R3-02: username changed" "$(jq -r .login.username <<<"$after")" "hide-user-2"
eqv "R3-02: password kept" "$(jq -r .login.password <<<"$after")" "HIDE-PW-SECRET"
eqv "R3-02: authenticator key kept" "$(jq -r .login.totp <<<"$after")" "JBSWY3DPEHPK3PXP"
eqv "R3-02: fields kept" "$(jq -c '[.fields[] | [.name,.value,.type]]' <<<"$after")" '[["pin","HIDDEN-PIN",1],["plain","visible",0]]'
eqv "R3-02: nothing pushed to password history" "$(jq '.passwordHistory // [] | length' <<<"$after")" 0

# ---- R3-07
wait $deleter 2>/dev/null
eqv "R3-07: saving a purged item says so" "$(jq -r '.gone[0].err' $r)" "This item was deleted on another device."
eqv "R3-07: and offers to discard and reload" "$(jq -r '.gone[0].reload_offered' $r)" true
eqv "R3-07: which closes the editor" "$(jq -r '.gone[0].after_editor' $r)" false
eqv "R3-07: and leaves nothing selected" "$(jq -r '.gone[0].after_selected' $r)" false
eqv "R3-07: a trashed item's save offers to reload" "$(jq -r '.gone[1].reload_offered' $r)" true
eqv "R3-07: after reload it shows where it is: the trash" "$(jq -r '.gone[1].after_filter' $r)" trash
eqv "R3-07: and is listed there" "$(jq -r '.gone[1].listed' $r)" true
bw restore item $trashed >/dev/null 2>&1

# ---- R3-06
eqv "R3-06: a save on an expired session offers to log in again" "$(jq -r .expire_relogin_offered $r)" true
eqv "R3-06: over the vault" "$(jq -r .expire_screen $r)" vault
eqv "R3-06: the edit stays open" "$(jq -r .expire_editor_kept $r)" true
eqv "R3-06: the offline copy stays" "$(jq -r .expire_cache_kept $r)" true
eqv "R3-06: after the master password, the edit is still there" "$(jq -r .expire_after_editor $r)" true
eqv "R3-06: with what was typed" "$(jq -r .expire_after_username $r)" "expire-user-2"
eqv "R3-06: and saves" "$(jq -r .expire_saved $r)" true
eqv "R3-06: the server has it" "$(bw sync >/dev/null; bw get item $exp | jq -r .login.username)" "expire-user-2"
eqv "R3-06: a sync on an expired session offers to log in again" "$(jq -r .sync_relogin_offered $r)" true
eqv "R3-06: Log out there leads to the login screen" "$(jq -r .sync_cancel_screen $r)" login
eqv "R3-06: and keeps the offline copy" "$(jq -r .sync_cache_kept $r)" true

# ---- R3-01
eqv "R3-01: a re-prompted note is not shown before the master password" "$(jq -r .note_shown_before $r)" false
eqv "R3-01: its Copy is on screen" "$(jq -r .note_copy_on_screen $r)" true
eqv "R3-01: Copy asks for the master password" "$(jq -r .note_copy_reprompt $r)" true
eqv "R3-01: nothing copied before it" "$(jq -r .note_clip_before $r)" ""
eqv "R3-01: after it, the note is copied" "$(jq -r .note_clip_after $r)" "$marker: r3-RP-NOTE-SECRET"
eqv "R3-01: and shown" "$(jq -r .note_shown_after $r)" true

print -- "\n$pass passed, $fail failed"
(( fail == 0 ))
