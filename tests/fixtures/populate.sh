#!/bin/zsh
# Fill the PBKDF2 test account through the OFFICIAL Bitwarden CLI, so the
# items carry exactly the ciphertext format the official clients write
# (per-item keys, URI checksums, password history, SSH keys, org items).
#
#   secretspec run --profile default -- tests/fixtures/populate.sh <org-id> <collection-id>
#
# Uses its own bw data directory; the user's own `bw` configuration is
# never touched.
set -euo pipefail
here=${0:A:h}
org=$1 col=$2
export BITWARDENCLI_APPDATA_DIR=${BWCUI_BW_HOME:-$here/../../tmp/bw-home}
export NODE_EXTRA_CA_CERTS=$here/home-ca.pem
mkdir -p $BITWARDENCLI_APPDATA_DIR
bw config server "$BWCUI_TEST_SERVER" >/dev/null
bw logout >/dev/null 2>&1 || true
export BW_SESSION=$(bw login "$BWCUI_TEST_EMAIL" "$BWCUI_TEST_PASSWORD" --raw)
bw sync >/dev/null

enc() { bw encode }
folder() { print -r -- "{\"name\":\"$1\"}" | enc | bw create folder | jq -r .id }
work=$(folder Work)
personal=$(folder "Personal ✓")

item() { print -r -- "$1" | enc | bw create item | jq -r .id }

github=$(item "$(jq -nc --arg f $work '{type:1,name:"GitHub",folderId:$f,favorite:true,notes:"main account\nsecond line",
  login:{username:"octo@example.com",password:"gh-Pa55!word",totp:"otpauth://totp/GitHub:octo?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
    uris:[{uri:"https://github.com/login",match:null},{uri:"github.com",match:0}]},
  fields:[{name:"recovery email",value:"r@example.com",type:0},{name:"api token",value:"ghp_secret123",type:1},{name:"2fa enabled",value:"true",type:2}]}')")
item "$(jq -nc --arg f $personal '{type:1,name:"Steam",folderId:$f,login:{username:"gamer",password:"st3am",totp:"steam://JBSWY3DPEHPK3PXP",uris:[{uri:"https://store.steampowered.com",match:null}]}}')" >/dev/null
item "$(jq -nc '{type:1,name:"Pässwörd ✓ 日本",login:{username:"ユーザー",password:"пароль🔑",uris:[]}}')" >/dev/null
item "$(jq -nc '{type:1,name:"Bank (reprompt)",reprompt:1,login:{username:"me",password:"b4nk",uris:[{uri:"https://bank.example",match:3}]}}')" >/dev/null
item "$(jq -nc '{type:3,name:"Visa",card:{cardholderName:"Jane Doe",brand:"Visa",number:"4111111111111111",expMonth:"12",expYear:"2030",code:"123"}}')" >/dev/null
item "$(jq -nc '{type:4,name:"Jane Doe",identity:{title:"Ms",firstName:"Jane",middleName:"Q",lastName:"Doe",address1:"1 Main St",city:"Springfield",state:"IL",postalCode:"62701",country:"US",company:"ACME",email:"jane@example.com",phone:"+1 555 0100",ssn:"123-45-6789",username:"jdoe",passportNumber:"X1234567",licenseNumber:"D123"}}')" >/dev/null
item "$(jq -nc '{type:2,name:"Recovery codes",secureNote:{type:0},notes:"a1b2-c3d4\ne5f6-g7h8\n"}')" >/dev/null
ssh_priv=$(ssh-keygen -q -t ed25519 -N "" -C test -f /dev/stdout <<<y 2>/dev/null | sed -n '/BEGIN/,/END/p' || true)
if [[ -n $ssh_priv ]]; then
  item "$(jq -nc --arg k "$ssh_priv" '{type:5,name:"Deploy key",sshKey:{privateKey:$k,publicKey:"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample test",keyFingerprint:"SHA256:example"}}')" >/dev/null || echo "note: this bw version cannot create SSH key items" >&2
fi
# password history: change the password twice
hist=$(item "$(jq -nc '{type:1,name:"Rotated",login:{username:"rot",password:"first",uris:[]}}')")
bw get item $hist | jq '.login.password="second"' | enc | bw edit item $hist >/dev/null
bw get item $hist | jq '.login.password="third"' | enc | bw edit item $hist >/dev/null
# trash
trash=$(item "$(jq -nc '{type:1,name:"Old login (trashed)",login:{username:"old",password:"old",uris:[]}}')")
bw delete item $trash >/dev/null
# organization item
item "$(jq -nc --arg o $org --arg c $col '{type:1,name:"Shared Wi-Fi",organizationId:$o,collectionIds:[$c],login:{username:"guest",password:"wifi-pass",uris:[]}}')" >/dev/null
bw sync >/dev/null
bw list items | jq 'length' | xargs echo "items now:"
bw logout >/dev/null
