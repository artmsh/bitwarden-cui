# `bwcui create` silently ignores `passwordHistory` in the draft (official `bw create item` stores it)
- Severity: minor
- Area: editor
- Expected: the draft format is the `bw get item` shape, so a draft that carries `passwordHistory` (e.g. re-created from a JSON export, or restoring a deleted item) should keep it. `bw create item` stores the supplied history.
- Actual: `createBody` always sends `"passwordHistory": null` (`src/edit.zig:168`) and `draftFromJson` never reads `passwordHistory` (`src/cli.zig:221-255`), so the supplied history is silently dropped; the new item has an empty history.
- Repro:
  ```sh
  source tmp/cli/env.sh; export BW_SESSION=...
  jq -nc '{type:1,name:"Draft history",login:{username:"u",password:"p"},passwordHistory:[{password:"oldpw",lastUsedDate:"2026-01-01T00:00:00.000Z"}]}' | zig-out/bin/bwcui create
  bw sync >/dev/null; bw get item <id> | jq .passwordHistory     # []
  # oracle:
  bw create item "$(jq -nc '{type:1,name:"Oracle draft history",login:{username:"u",password:"p"},passwordHistory:[{password:"oldpw",lastUsedDate:"2026-01-01T00:00:00.000Z"}]}' | base64 | tr -d '\\n')"
  bw get item <id> | jq .passwordHistory                          # [{"password":"oldpw",...}]
  ```
- Evidence: `qa/logs/cli/b12-faces.log` section D ("bwcui create with passwordHistory -> server history: []", "bw create with passwordHistory -> server history: [{...}]").
- Notes: no data on the server is damaged; it only affects import/restore-style workflows. `edit` does carry the existing history (verified: a 7-change sequence left the newest 5 entries, `qa/logs/cli/b12-faces.log` section A). Also verified as *not* a defect (matches bw): `secureNote.type` in the draft is normalised to 0 by both clients, and `favorite`/`reprompt`/`folderId` are honoured on create.
