#!/bin/zsh
# End-to-end: bwcui (this project's core) against the official Bitwarden CLI
# as oracle, on the live test Vaultwarden.
#
#   SECRETSPEC_REASON="bitwarden-cui E2E" secretspec run --profile default -- tests/e2e.sh
#
# Checks: every item decrypts to exactly what `bw` sees; TOTP codes agree;
# items created/edited by bwcui read back correctly in `bw` (item keys, URI
# checksums, password history, untouched fields preserved); delete/restore.
set -euo pipefail
root=${0:A:h:h}
tmp=$root/tmp/e2e; rm -rf $tmp; mkdir -p $tmp
export BITWARDENCLI_APPDATA_DIR=$root/tmp/bw-home NODE_EXTRA_CA_CERTS=$root/tests/fixtures/home-ca.pem
export BWCUI_HOME=$tmp/bwcui BWCUI_PASSWORD=$BWCUI_TEST_PASSWORD
(cd $root && zig build cli -Doptimize=ReleaseSafe)
cui=$root/zig-out/bin/bwcui
pass=0; fail=0
ok()  { pass=$((pass+1)); print -- "ok   $1" }
bad() { fail=$((fail+1)); print -- "FAIL $1"; [[ -n ${2:-} ]] && print -- "$2" | head -40 }

bw logout >/dev/null 2>&1 || true
bw config server "$BWCUI_TEST_SERVER" >/dev/null
export BW_SESSION=$(bw login "$BWCUI_TEST_EMAIL" "$BWCUI_TEST_PASSWORD" --raw)

# --- 1. login + full decrypt vs oracle ---
$cui login "$BWCUI_TEST_SERVER" "$BWCUI_TEST_EMAIL" > $tmp/login.txt && ok "bwcui login ($(cat $tmp/login.txt))" || bad "bwcui login"
norm='[ .[] | {id, name, type, folderId, organizationId, favorite, reprompt, notes,
  login: (if .login then {username: .login.username, password: .login.password, totp: .login.totp, uris: [(.login.uris // [])[] | .uri]} else null end),
  card: (.card // null | if . then {cardholderName, brand, number, expMonth, expYear, code} else null end),
  identity: (.identity // null | if . then {title, firstName, middleName, lastName, username, company, ssn, passportNumber, licenseNumber, email, phone, address1, address2, address3, city, state, postalCode, country} else null end),
  sshKey: (.sshKey // null | if . then {privateKey, publicKey, keyFingerprint} else null end),
  fields: [(.fields // [])[] | {name, value, type}],
  history: [(.passwordHistory // [])[] | .password] } ] | sort_by(.id)'
bw sync >/dev/null
bw list items | jq -S "$norm" > $tmp/oracle.json
bw list items --trash | jq -S "$norm" > $tmp/oracle-trash.json
$cui dump > $tmp/dump-raw.json
jq -S "[.[] | select(.deleted | not)] | $norm" $tmp/dump-raw.json > $tmp/mine.json
jq -S "[.[] | select(.deleted)] | $norm" $tmp/dump-raw.json > $tmp/mine-trash.json
n=$(jq length $tmp/oracle.json)
if d=$(diff $tmp/oracle.json $tmp/mine.json); then ok "decrypt matches bw for all $n items"; else bad "decrypt differs from bw" "$d"; fi
if d=$(diff $tmp/oracle-trash.json $tmp/mine-trash.json); then ok "trash matches bw ($(jq length $tmp/oracle-trash.json))"; else bad "trash differs" "$d"; fi

# --- 2. TOTP agrees with bw ---
for name in GitHub Steam; do
  id=$(jq -r --arg n $name '.[] | select(.name==$n) | .id' $tmp/oracle.json)
  for try in 1 2; do
    a=$(bw get totp $id); b=$($cui totp $id)
    [[ $a == $b ]] && break
  done
  [[ $a == $b ]] && ok "totp $name ($a)" || bad "totp $name: bw=$a bwcui=$b"
done

# the server's encrypted cipher as bw last synced it (`bw get item` never shows the item key)
raw() { jq -c --arg id $1 '[to_entries[] | select(.key | endswith("_ciphers_ciphers")) | .value[$id]] | first' $BITWARDENCLI_APPDATA_DIR/data.json }

# --- 3. create in bwcui, read in bw ---
new=$(jq -nc '{type:1,name:"Created by bwcui ✓",notes:"n1",login:{username:"cui-user",password:"cui-pass",totp:"JBSWY3DPEHPK3PXP",uris:[{uri:"https://cui.example/path",match:null}]},
  fields:[{name:"pin",value:"4321",type:1},{name:"plain",value:"x",type:0}]}' | $cui create)
bw sync >/dev/null
got=$(bw get item $new | jq -S '{name, notes, u: .login.username, p: .login.password, t: .login.totp, uris: [.login.uris[].uri], f: [.fields[] | {name,value,type}]}' | jq -S --argjson k "$(raw $new | jq '.key | type == "string" and startswith("2.")')" '. + {key: $k}')
want=$(jq -nS '{name:"Created by bwcui ✓",notes:"n1",u:"cui-user",p:"cui-pass",t:"JBSWY3DPEHPK3PXP",uris:["https://cui.example/path"],f:[{name:"pin",value:"4321",type:1},{name:"plain",value:"x",type:0}],key:true}')
[[ $got == $want ]] && ok "bwcui-created item reads back in bw (with item key)" || bad "created item mismatch" "$(diff <(print -r -- $want) <(print -r -- $got))"

# --- 4. edit an official-client item in bwcui: changed fields + history, the rest preserved ---
gh=$(jq -r '.[] | select(.name=="GitHub") | .id' $tmp/oracle.json)
before=$(bw get item $gh)
key_before=$(raw $gh | jq -r .key)
jq -c '.login.password="gh-NEW-pass" | .fields = [.fields[] | if .name=="api token" then .value="ghp_rotated" else . end]' <<<"$before" | $cui edit $gh
bw sync >/dev/null
after=$(bw get item $gh)
chk() { [[ $(jq -r "$2" <<<"$after") == $3 ]] && ok "edit: $1" || bad "edit: $1 (got $(jq -c "$2" <<<"$after"))" }
chk "password changed"             '.login.password' 'gh-NEW-pass'
chk "old password in history"      '.passwordHistory[0].password' 'gh-Pa55!word'
chk "hidden field change in history" '[.passwordHistory[].password] | index("api token: ghp_secret123") != null' 'true'
chk "hidden field updated"         '.fields[] | select(.name=="api token") | .value' 'ghp_rotated'
chk "URIs survive (checksums valid)" '[.login.uris[].uri] | join(",")' 'https://github.com/login,github.com'
chk "TOTP seed preserved"          '.login.totp' "$(jq -r .login.totp <<<"$before")"
chk "notes preserved"              '.notes' "$(jq -r .notes <<<"$before")"
chk "favorite preserved"           '.favorite' 'true'
key_after=$(raw $gh | jq -r .key)
[[ $key_after == $key_before ]] && ok "edit: item key unchanged ($([[ $key_before == 2.* ]] && print item key || print no item key))" || bad "edit: item key changed ($key_before -> $key_after)"
chk "passwordRevisionDate set"     '.login.passwordRevisionDate != null' 'true'

# --- 5. edit an organization item ---
org_item=$(jq -r '.[] | select(.name=="Shared Wi-Fi") | .id' $tmp/oracle.json)
bw get item $org_item | jq -c '.login.password="wifi-2"' | $cui edit $org_item
bw sync >/dev/null
[[ $(bw get item $org_item | jq -r .login.password) == wifi-2 ]] && ok "org item edit reads back in bw" || bad "org item edit"

# --- 6. delete / restore / permanent delete ---
$cui delete $new; bw sync >/dev/null
[[ $(bw get item $new | jq -r '.deletedDate != null') == true ]] && ok "soft delete" || bad "soft delete"
$cui restore $new; bw sync >/dev/null
[[ $(bw get item $new | jq -r '.deletedDate == null') == true ]] && ok "restore" || bad "restore"
$cui delete $new --permanent; bw sync >/dev/null
bw get item $new >/dev/null 2>&1 && bad "permanent delete" || ok "permanent delete"

# --- 7. offline unlock from the cached vault, wrong password rejected ---
BWCUI_PASSWORD=wrong $cui dump-cached >/dev/null 2>&1 && bad "wrong password accepted" || ok "wrong password rejected"

# restore the GitHub fixture for the next run
jq -c '.' <<<"$before" | $cui edit $gh --force
bw logout >/dev/null
print -- "\n$pass passed, $fail failed"
(( fail == 0 ))
