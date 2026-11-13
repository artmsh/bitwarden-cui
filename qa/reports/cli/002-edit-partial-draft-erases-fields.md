# `bwcui edit` with a partial item JSON silently erases fields (official `bw edit item` merges)
- Severity: major
- Area: editor
- Expected: editing an item from JSON should behave like the official client: fields present in the draft win, fields absent from the draft are taken from the item as stored (`bw edit item <id> <b64json>` fills missing fields from the current item). At minimum, removing credentials should not be a silent side effect of editing an unrelated field.
- Actual: `draftFromJson` has no notion of "absent"; every modeled field defaults to empty/null (`src/cli.zig:221-255`, `src/edit.zig:26-44`) and `updateBody` re-encrypts name/notes/sub-object/custom fields unconditionally (`src/edit.zig:200-259`). So `echo '{"type":1,"name":"new name"}' | bwcui edit <id>` clears notes, favorite, reprompt, login.username, login.password, login.totp and all URIs, and pushes the old password (and each changed hidden field) into `passwordHistory`. Custom fields absent from the draft are dropped too (that part matches bw).
- Repro:
  ```sh
  source tmp/cli/env.sh; export BW_SESSION=$(bw login "$QA_EMAIL" "$QA_PASSWORD" --raw)
  id=$(jq -nc '{type:1,name:"victim",notes:"keep me",favorite:true,reprompt:1,login:{username:"victim",password:"hunter2",totp:"JBSWY3DPEHPK3PXP",uris:[{uri:"https://victim.example",match:0}]},fields:[{name:"pin",value:"1234",type:1}]}' | zig-out/bin/bwcui create)
  printf '{"type":1,"name":"renamed"}' | zig-out/bin/bwcui edit $id
  bw sync >/dev/null; bw get item $id | jq '{name,notes,favorite,reprompt,login,passwordHistory}'
  ```
- Evidence: `qa/logs/cli/b10-evidence.log` section C —
  before: `{"name":"Partial edit repro","notes":"keep me","favorite":true,"reprompt":1,"u":"victim","p":"hunter2","t":"JBSWY3DPEHPK3PXP","uris":["https://victim.example"],"hist":[]}`
  after: `{"name":"Partial edit RENAMED","notes":null,"favorite":false,"reprompt":0,"u":null,"p":null,"t":null,"uris":[],"hist":["hunter2"]}`
  Oracle comparison in `qa/logs/cli/b11-oracle-merge.log`: the same partial payload through `bw edit item` (base64-encoded, bw >= 2026.10 requires that) returned `{"name":"bw merge RENAMED","notes":null,"favorite":false,"reprompt":0,"u":"bwuser","p":"bwpass","t":"JBSWY3DPEHPK3PXP","uris":["https://bw.example"],"f":[{"name":"pin","value":"9999","type":1}]}` — username, password, TOTP, URIs and custom fields survived; the control run of the identical draft through `bwcui edit` wiped all of them.
- Notes: data loss. The password survives only because it is copied into `passwordHistory` (capped at 5 entries, and not displayed by every client); the username/TOTP/URIs/custom fields are gone outright. The CLI offers no way to express "leave this field alone", so the safe usage rule is "always feed a full `bw get item` JSON" — which is undocumented (`src/cli.zig:10-13` only says `bwcui edit <id> < draft.json`").
