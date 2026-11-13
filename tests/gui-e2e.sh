#!/bin/zsh
# End-to-end through the window: the real GUI code (headless harness, real
# clicks and typing at the widgets' laid-out positions, private pasteboard)
# reads an item with its copy buttons, edits it in the item window, creates
# a login and moves it to the trash, all on the live test Vaultwarden. The
# official Bitwarden CLI is the oracle.
#
#   SECRETSPEC_REASON="bitwarden-cui GUI E2E" secretspec run --profile default -- tests/gui-e2e.sh
set -euo pipefail
root=${0:A:h:h}
tmp=$root/tmp/gui-e2e; rm -rf $tmp; mkdir -p $tmp/out
export BITWARDENCLI_APPDATA_DIR=$root/tmp/bw-home NODE_EXTRA_CA_CERTS=$root/tests/fixtures/home-ca.pem
export BWCUI_HOME=$tmp/bwcui BWCUI_PASSWORD=$BWCUI_TEST_PASSWORD
(cd $root && zig build && zig build cli -Doptimize=ReleaseSafe)
cui=$root/zig-out/bin/bwcui
harness=$root/zig-out/bin/bwcui-harness
pass=0; fail=0
ok()  { pass=$((pass+1)); print -- "ok   $1" }
bad() { fail=$((fail+1)); print -- "FAIL $1"; [[ -n ${2:-} ]] && print -- "$2" | head -40 }
eqv() { [[ $2 == $3 ]] && ok "$1" || bad "$1" "window: $2"$'\n'"bw:     $3" }
# the server's encrypted cipher as bw last synced it
raw() { jq -c --arg id $1 '[to_entries[] | select(.key | endswith("_ciphers_ciphers")) | .value[$id]] | first' $BITWARDENCLI_APPDATA_DIR/data.json }

bw logout >/dev/null 2>&1 || true
bw config server "$BWCUI_TEST_SERVER" >/dev/null
export BW_SESSION=$(bw login "$BWCUI_TEST_EMAIL" "$BWCUI_TEST_PASSWORD" --raw)
bw sync >/dev/null
gh=$(bw list items --search GitHub | jq -r '.[] | select(.name=="GitHub") | .id')
before=$(bw get item $gh)
key_before=$(raw $gh | jq -r .key)
created=""
cleanup() {
  # put the GitHub fixture back, purge what the window created
  jq -c '.' <<<"$before" | $cui edit $gh --force >/dev/null 2>&1 || print -- "WARN: could not restore the GitHub fixture"
  [[ -n $created ]] && { $cui delete $created --permanent >/dev/null 2>&1 || print -- "WARN: could not purge $created" }
  bw logout >/dev/null 2>&1 || true
}
trap cleanup EXIT

# the window starts from a logged-in, locked account, as after a restart
$cui login "$BWCUI_TEST_SERVER" "$BWCUI_TEST_EMAIL" >/dev/null
if ! printf %s "$BWCUI_TEST_PASSWORD" | $harness rw $tmp/out 2>$tmp/harness.log; then
  bad "harness rw" "$(tail -20 $tmp/harness.log)"
  print -- "\n$pass passed, $fail failed"; exit 1
fi
r=$tmp/out/rw.json
created=$(jq -r .created_id $r)

# --- read: what the copy buttons put on the pasteboard ---
eqv "read: username"            "$(jq -r .username $r)" "$(jq -r .login.username <<<"$before")"
eqv "read: password"            "$(jq -r .password $r)" "$(jq -r .login.password <<<"$before")"
eqv "read: password marked concealed on the pasteboard" "$(jq -r .password_concealed $r)" true
eqv "read: website 1"           "$(jq -r .uri0 $r)" "$(jq -r '.login.uris[0].uri' <<<"$before")"
eqv "read: website 2"           "$(jq -r .uri1 $r)" "$(jq -r '.login.uris[1].uri' <<<"$before")"
eqv "read: notes (multi-line)"  "$(jq -r .notes $r)" "$(jq -r .notes <<<"$before")"
eqv "read: hidden field"        "$(jq -r .api_token $r)" "$(jq -r '.fields[] | select(.name=="api token") | .value' <<<"$before")"
want_totp=$(python3 -I -c '
import base64, hashlib, hmac, struct, sys, urllib.parse
seed, t = sys.argv[1], int(sys.argv[2])
q = urllib.parse.parse_qs(urllib.parse.urlparse(seed).query) if seed.startswith("otpauth://") else {"secret": [seed]}
key = base64.b32decode(q["secret"][0].upper().replace(" ", "") + "=" * (-len(q["secret"][0]) % 8))
period = int(q.get("period", ["30"])[0]); digits = int(q.get("digits", ["6"])[0])
h = hmac.new(key, struct.pack(">Q", t // period), getattr(hashlib, q.get("algorithm", ["SHA1"])[0].lower())).digest()
o = h[-1] & 15
print(str((struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 10 ** digits).zfill(digits))
' "$(jq -r .login.totp <<<"$before")" "$(jq -r .totp_at $r)")
eqv "read: verification code (RFC 6238 at copy time)" "$(jq -r .totp $r)" "$want_totp"

# --- write: the item window's edit, read back by bw ---
bw sync >/dev/null
after=$(bw get item $gh)
chk() { eqv "edit: $1" "$(jq -c "$2" <<<"$after")" "$3" }
chk "username changed"            '.login.username' '"gui-user@example.com"'
chk "password changed"            '.login.password' '"GUI-Pa55-new!"'
chk "notes changed"               '.notes' '"notes from the window ✓"'
chk "hidden field changed"        '.fields[] | select(.name=="api token") | .value' '"ghp_from_window"'
chk "website added, others and match kept" '[.login.uris[] | {uri, match}]' \
  "$(jq -c '[.login.uris[] | {uri, match}] + [{uri:"https://gui.example/x", match:null}]' <<<"$before")"
chk "other fields untouched"      '[.fields[] | select(.name!="api token") | {name, value, type}]' \
  "$(jq -c '[.fields[] | select(.name!="api token") | {name, value, type}]' <<<"$before")"
chk "old password in history"     '.passwordHistory[0].password' '"gh-Pa55!word"'
chk "hidden field change in history" '[.passwordHistory[].password] | index("api token: ghp_secret123") != null' 'true'
chk "TOTP seed kept"              '.login.totp' "$(jq -c .login.totp <<<"$before")"
chk "folder kept"                 '.folderId' "$(jq -c .folderId <<<"$before")"
chk "favorite kept"               '.favorite' 'true'
chk "re-prompt kept"              '.reprompt' "$(jq -c .reprompt <<<"$before")"
chk "passwordRevisionDate moved"  ".login.passwordRevisionDate != $(jq -c .login.passwordRevisionDate <<<"$before")" 'true'
eqv "edit: item key unchanged"    "$(raw $gh | jq -r .key)" "$key_before"

# --- create in the window, then trash it there ---
if [[ -z $created || $created == null ]]; then
  bad "create: no id"
else
  got=$(bw get item $created | jq -cS '{name, u: .login.username, p: .login.password, t: .login.totp,
    uris: [.login.uris[] | {uri, match}], f: [.fields[] | {name, value, type}], folderId, organizationId, trashed: (.deletedDate != null)}')
  want=$(jq -ncS '{name:"GUI created ✓", u:"gui-new-user", p:"gui-new-Pa55", t:"JBSWY3DPEHPK3PXP",
    uris:[{uri:"https://created.example/login", match:null}], f:[{name:"pin", value:"2468", type:1}], folderId:null, organizationId:null, trashed:true}')
  eqv "create: every field reads back in bw, item in the trash" "$got" "$want"
  eqv "create: has its own item key" "$(raw $created | jq -r '.key | type == "string" and startswith("2.")')" true
fi

print -- "\n$pass passed, $fail failed"
[[ $fail == 0 ]]
