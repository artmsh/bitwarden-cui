# SSH key items created through `bwcui create` lose all key material
- Severity: major
- Area: editor
- Expected: `bwcui create` with a type-5 draft (`bw get item` shape, `sshKey.privateKey/publicKey/keyFingerprint`) stores and encrypts the key material, like it does for login/card/identity fields. README lists "SSH keys" among supported item types (read and edit of an existing SSH key works fine).
- Actual: the `sshKey` sub-object is sent as an empty object `{}`; the three fields are never encrypted or included. `bw sync && bw get item <id>` returns `{"privateKey":"","publicKey":"","keyFingerprint":""}`; the raw server cipher (`data.json`, *_ciphers_ciphers) has `sshKey: null`. The command prints the new id and exit 0, so the loss is silent. `bwcui dump` of the same item shows `null` for all three fields.
- Repro:
  ```sh
  source tmp/cli/env.sh
  export BW_SESSION=$(... ./bw login "$QA_EMAIL" "$QA_PASSWORD" --raw)
  jq -nc '{type:5,name:"SSH create repro",sshKey:{privateKey:"-----BEGIN OPENSSH PRIVATE KEY-----\\nA\\n-----END OPENSSH PRIVATE KEY-----",publicKey:"ssh-ed25519 AAAA qa@host",keyFingerprint:"SHA256:abcdef"}}' | zig-out/bin/bwcui create
  # -> id; then
  bw sync >/dev/null; bw get item <id> | jq .sshKey
  # -> {"privateKey":"","publicKey":"","keyFingerprint":""}
  ```
  Full script: `qa/scen/cli/b10-evidence.sh` section B (also `qa/scen/cli/b1-items.sh` item 5).
- Evidence: `qa/logs/cli/b10-evidence.log` section B ("server cipher sshKey: null", "bw get item sshKey: {\"privateKey\":\"\",\"publicKey\":\"\",\"keyFingerprint\":\"\"}"); `qa/logs/cli/b5-edit.log` section A (the same item, and the proof that *editing* keeps a real SSH key); the create-side scenario is `qa/scen/cli/b1-items.sh` item 5 (re-run with `ROOT=$PWD zsh qa/scen/cli/b1-items.sh`, output reproduced in b10).
- Notes: data loss — the private key is gone before it ever reaches the server and the CLI reports success. Cause: `src/edit.zig:104-112` (`fillSubObject` returns right after `if (d.kind == .ssh_key) break;` without encrypting any `sshKey` field), so `createBody` puts an empty `sshKey` object. Editing an SSH key item is unaffected (the sub-object is copied from the server cipher, verified with an SSH item created by the official `bw` CLI: `bwcui edit` preserved all three fields).