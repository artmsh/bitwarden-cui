# A `bwcui edit` racing another client silently reverts the other client's change (no conflict detection)
- Severity: minor
- Area: editor
- Expected: either optimistic concurrency (the `lastKnownRevisionDate` that `updateBody` already sends, `src/edit.zig:260`) or at least a documented last-writer-wins rule. The official `bw` CLI has no merge either, so the bar here is parity plus a fix that is already half-present in the request body.
- Actual: the update is a blind PUT built from a GET at the start of `updateCipher` (`src/session.zig:391-408`). If another client changes the item in between, the stale PUT overwrites it completely: a field the racing client set is lost and `revisionDate` moves forward as if nothing was wrong. No warning, exit 0. `lastKnownRevisionDate` is included in the body but Vaultwarden does not act on it here (the edit succeeds).
- Repro:
  ```sh
  source tmp/cli/env.sh; export BW_SESSION=...
  rid=$(printf '{"type":1,"name":"Race with bw","login":{"username":"u","password":"p"}}' | zig-out/bin/bwcui create); bw sync
  old=$(bw get item $rid)                                     # bwcui reads this in edit, but simulate the race:
  bw edit item $rid "$(mk() { printf '%s' "$1"|base64|tr -d '\\n'; }; mk "$(jq -c '.name="set by bw"|.login.password="bw-pass"' <<<"$old")")"
  jq -c '.name="set by bwcui (stale)"' <<<"$old" | zig-out/bin/bwcui edit $rid
  bw sync; bw get item $rid | jq '{name,p:.login.password}'   # bw-pass is gone, no error anywhere
  ```
  (In the scripted run the bw edit is applied first and the stale JSON is then pushed by bwcui; a true interleaving inside the two HTTP calls is the same code path.)
- Evidence: `qa/logs/cli/b14-cross-client.log` section C ("server after bw edit: ...bw-pass...", "server after bwcui edit: ...p...", `bwcui edit rc=0`).
- Notes: the same script also shows that a `collectionIds` change in the edit draft is silently ignored by both bwcui and bw (server keeps the existing collections — verified against the oracle), and that bwcui's sync correctly picks up bw-side creates, deletes and restores (`qa/logs/cli/b14-cross-client.log` sections A/E). The race is inherent to read-modify-write clients; the report is about the absence of a guard the code already half-implements.
