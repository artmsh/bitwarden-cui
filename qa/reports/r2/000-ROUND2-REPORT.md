# BitwardenCUI QA, round 2 (2026-11-11)

Build under test (uncommitted fixes on top of `de1cb2c`), hashes unchanged from start to end of the round:

| Binary | sha1 (12) |
|---|---|
| `zig-out/bin/bwcui` | `aa91b581d5e6` |
| `zig-out/bin/bwcui-harness` | `0ddc68dc0443` |
| `zig-out/BitwardenCUI.app/.../BitwardenCUI` | `85dede7b24d1` |

Server `https://vault.example` (Vaultwarden), QA account `qa-lead-a@`, oracle `bw` in `tmp/qa2/bw`.
Window scenarios ran on the visible `.app` (own `BWCUI_HOME=tmp/qa2/gui-home`, driven by pid, OCR and the real pasteboard).
No product code was changed, and nothing was built.

Scripts: `qa/scen/r2/` (`lib.sh`, `c1-partial-edit.sh`, `c2-regress-cli.sh`, `c3-concurrency.sh`, `drv.py`, `g-window.py`).
Logs: `qa/logs/r2/`. Screenshots: `qa/shots/r2/`.
Project suites on this build: `tests/cli.sh` 57/57 and `tests/gui-regress.sh` 27/27 (`qa/logs/r2/suite-*.log`).

## 1. Regression matrix (round-1 findings)

| # | Round-1 finding | Now | Evidence |
|---|---|---|---|
| M1 | Editor drops websites/fields past 16/24 | fixed | gui-regress: 18 URIs, 26 fields, 3000-char value kept |
| M2 | Partial `edit` wipes fields | fixed | c1 steps 1–2: only given keys change; the password change goes to history |
| M3 | `create` loses SSH key | fixed | c2: `bw get item` shows all 3 values |
| M4 | Concurrent processes on one home fail | fixed | c3: 3×12 parallel syncs + 6 creates/6 syncs, 0 failures, `vault.json` parses |
| M5 | No network timeout | fixed (CLI) | cli.sh silent-server check with a 2 s override. The window shares the client but was not run; the 30 s default was not timed. |
| M6 | Long name hides Edit/trash | fixed | gui-regress |
| M7 | `>>` truncates | fixed | c2: 3 lines kept |
| M8 | Panics on out-of-range ints | fixed | c2: 12 malformed drafts, each a sentence + rc 1 |
| M9 | CLI accepts http:// | fixed | c2: `http://`, `HTTP://`, scheme-less all refused |
| m1 | Lock leaves the secret on the pasteboard | fixed | real window: ⌘P then ⌘L leaves the pasteboard empty |
| m2 | Opaque `Network` | fixed | refused / unknown host have distinct sentences |
| m3 | Esc / quit lose the draft | fixed, with new issues | ⌘Q and ⌘W are refused with a message. New issues: R2-03, R2-04, R2-08 |
| m4 | `create` ignores history | fixed | c2. Bad dates are a new issue: R2-15 |
| m5 | Racing edit silently reverts | fixed | GUI stale save is refused and `bw`'s change survives; CLI stale `revisionDate` is refused |
| m6 | TOTP ring assumes 30 s | fixed | real window: 60 s / 8 digits shows 53 s left, code `50117515` = `bwcui totp` |
| m7 | `folder-create` accepts empty/huge | fixed | c2 |
| m8 | Harness `shots` runs not reproducible | not re-run | `shotOn` now asserts the screen (code only) |
| m9 | Empty connector error | fixed | c2 |
| p3 | Blank or multi-line names | fixed | gui-regress newline/tab and long-name rows |
| p1 | Bare Zig error names | fixed | c2: corrupt `account.json` gives a sentence |
| p2 | `generate` nonsense args | fixed | c2 |
| i1 | `dump` shape | fixed | keys are a superset of `bw` (adds `deleted`, `deletedDate`) |

Also verified OK this round:
- Offline: unlock from cache with the server down shows "Offline copy". A save then fails with "Cannot reach the server: the connection was refused." and the draft stays in the editor.
- Two consecutive GUI saves without a sync give no false conflict.
- `dump → edit` and `bw get item → edit` round-trips change nothing and add no history.

## 2. New findings

### R2-01 Custom fields after the 16th copy and reveal the 16th field's value (major)
- Area: item view
- Expected: Copy on `fld17` copies `val-17-secret`. The eye on `fld17` reveals only `fld17`.
- Actual: Copy on `fld17` and on `fld18` both put **`val-15-secret`** on the pasteboard. So copying the *plain* field `fld18` hands over a different, hidden secret. One eye click reveals `fld15`, `fld17` and `fld19` together.
- Cause: `vault_view.zig` details() calls `customRow(..., @intCast(@min(i, 15)))`. Every field at index ≥ 15 shares index 15, which is used for the copy action, the reveal bit (`32+i`) and the widget id (`1000+i`).
- Repro: `g-window.py setup && g-window.py run` (G1). The item has 20 alternating text/hidden fields.
- Evidence: `qa/shots/r2/g1-reveal-fld17.png` (three hidden fields revealed by one click); `qa/logs/r2/g-window.log` (`G1 fld17 copy -> 'val-15-secret'`, `G1 fld18 copy -> 'val-15-secret'`). Reproduced in 2 of 2 runs. Details: `qa/reports/r2/item-view/001-custom-fields-past-16-copy-wrong-value.md`.
- Notes: the wrong credential gets pasted, and a hidden value leaks where a plain one was expected. M1 made >16 fields editable, so these items now exist in practice. `tests/gui-regress.sh` checks only the editor, not the detail view.

### R2-02 Password-history Copy bypasses master-password re-prompt (major)
- Area: item view / security
- Expected: on a re-prompt item, copying an old password asks for the master password, as Show passwords and every other secret action already do.
- Actual: expand "Password history (1)" and click its copy icon: `rp-OLD-pw-1` is on the pasteboard (concealed) with no prompt. Control: Copy on the current password opens "Confirm your master password".
- Cause: in the history accordion, `if (x.iconButton(...Copy...)) decrypt(...) + app.copySecret(...)` calls the copy directly instead of `requestSecret`. It also ignores `cph.view_password`, so an organization "hide passwords" collection is bypassed too (that part is code-level; it needs a second org member to run).
- Repro: G2 in `g-window.py`.
- Evidence: `qa/shots/r2/g2-history-open.png`, `g2-history-copied.png` (toast "Password copied"); `qa/logs/r2/g-window.log` (`G2 history copy -> 'rp-OLD-pw-1' (re-prompt asked: False)`). Reproduced in 2 of 2 runs. Details: `qa/reports/r2/security/001-history-copy-bypasses-reprompt.md`.
- Docs: contradicts the README's "master-password re-prompt" feature.
- Notes: old passwords are often still valid elsewhere.

### R2-03 Esc reaches both the inner popup and the item editor (minor)
- Area: editor
- Expected: Esc closes only the topmost layer: the generator dialog or an open select/menu.
- Actual:
  - Clean editor with the generator open: one Esc closes both the generator and the editor (`g4a-gen-open.png` → `g4a-after-esc.png`).
  - Clean editor with the Folder select open: one Esc closes the select and the editor.
  - Dirty editor with the generator open: one Esc closes the generator *and* arms discard ("You have unsaved changes. Press Esc again…"). The user's next Esc, meant for the editor, discards.
- Cause: `editor.dialog()` acts on `cui_key_pressed(ESCAPE)` regardless of whether a child consumed it.
- Evidence: `qa/logs/r2/g-window.log` G3 and G3b (`editor still open: False`), G4 (warning after the one Esc that closed the generator); `qa/shots/r2/g4h-select-open.png`, `g4h-esc.png`.

### R2-04 Discard stays armed after more editing (minor)
- Area: editor
- Expected: after the "Press Esc again" warning, new edits re-arm the warning.
- Actual: Esc (warning), then type `-much-more-work`, then one Esc: the editor closes and everything typed is gone. `discard_armed` is reset only by Save.
- Evidence: `qa/logs/r2/g-window.log` G4 (`editor open after more edits + 1 Esc: False`).
- Docs: contradicts the README's "a second Escape discards changes": after more editing, the first Esc discards.

### R2-05 Auto-lock silently throws away an unsaved draft (minor / improvement)
- Area: editor / lock
- Steps: set the timeout to 1 minute, open Edit on an item, type, and wait 75 s. The vault locks; after unlocking, the editor is gone with no notice that changes were discarded.
- Notes: discarding on lock is defensible for security, but quit and close now protect drafts while lock silently does not. At minimum say "unsaved changes were discarded" after unlock. Sleep and screen-lock take the same path (`lockNow → wipeUiSecrets → closeEditor`).

### R2-06 Name autofocus works only on the first editor of a session (minor)
- Area: editor
- After ⌘N, typed text did not reach Name in 7 of 8 opens (`g4d-0.png`; `g-window.log` G5 False/False). The one success was the first ⌘N of a freshly started app. On the scripted fresh run, the first open also failed, so this is intermittent, not strictly "first open only".
- Suspected cause (not proven): the widget id `name` is reused, and CUI focuses a field only when it is created. The lock screen got an `epoch` fix for the same issue.

### R2-07 Values pasted into a new item are cut at 1024 bytes without notice (minor)
- Area: editor
- New login, paste a 3000-character password (`Q…Q!`), Save: `bw get item` shows 1024 characters and the trailing `!` is lost.
- Cause: a new item's fields are `Text.init(min, "")` = 1025 bytes. Reproduced twice (`g-window.log` G6: 1024). From reading the code, not run: existing values get only +1024 slack, so the same cut should apply when appending more than 1 KB.
- Notes: same class as M1 (silent truncation of what the user entered). A long API key or SSH passphrase gets saved wrong, with no error.

### R2-08 SIGTERM / SIGINT / SIGHUP are swallowed while the editor has unsaved changes (minor)
- Area: lifecycle
- With a dirty editor, `kill -TERM <pid>` does nothing. The process was still running 6.5 s later (`ps` stat `Ss`), and again in `g-window.log` G7. Signals are routed to `[NSApp terminate:]`, which the unsaved guard cancels, and the signal is not re-delivered.
- Notes: logout/shutdown are exempt (quit reason). But `killall`, `launchctl stop`, or Ctrl-C from a terminal now hang until SIGKILL. SIGKILL is worse for the clipboard secret.

### R2-09 Search is ASCII-only case-insensitive (minor)
- Area: vault list
- `pässw` and `Pässwörd` find "Pässwörd ✓ 日本", but `PÄSSW` gives "No matching items". `std.ascii.lowerString` on the query and the index does not fold Ä/Ö/Ü, Cyrillic, Greek and so on. Bitwarden clients match case-insensitively in Unicode.

### R2-10 CLI `edit`: some keys are silently ignored, exit 0 (minor)
- `{"login": null}`: no change, rc 0. The README says "JSON `null` clears one".
- `{"card": {"number": "4111"}}` on a login: no change, rc 0. Keys of another item type are dropped silently.
- Expected: either do what the README says or refuse with a sentence. Log `qa/logs/r2/c1-partial-edit.log` steps 4 and 8.

### R2-11 CLI argument and state slips (minor)
- `bwcui delete <id> --perm` (a typo, or any other 2nd argument) **moves the item to trash**, rc 0, with no warning. Only the exact `--permanent` purges (c1 step 16).
- `bwcui edit <trashed-id>` changes a trashed item (rc 0). The window refuses to edit trashed items.
- `bwcui restore <live-id>`: rc 0, no-op.
- Wording differs: `delete <unknown>` gives the server's "Cipher doesn't exist", while `edit/totp <unknown>` gives "no item …".

### R2-12 `bwcui login '' <email>` silently logs in against bitwarden.com (minor, privacy)
- An empty server argument means the default: `api.zig:48` maps `""` to `https://identity.bitwarden.com` / `api.bitwarden.com`. In a script, an unset `$SERVER` sends a prelogin and a login with the master-password hash to Bitwarden's cloud. Observed: `login '' a@b.c` answered "Username or password is incorrect".
- This round sent one such request by accident: email `a@b.c` and a password hash derived from the throwaway QA password, salted with `a@b.c`. It is not the vault.example account's hash.
- Expected: require an explicit `https://vault.bitwarden.com` (or a flag), or at least print which server was contacted.

### R2-13 Conflict state: footer pushed out, no way forward but losing the draft (polish / improvement)
- After a refused stale save, the "Could not save" alert grows the dialog, and Save/Cancel fall below the dialog edge in a 760-px window (`qa/shots/r2/g5-conflict.png`; only ⌘S is reachable).
- "Reload it and edit again" has no action. The only path is Esc, Esc (discard) and reopen. From reading the code, not run: every later Save on the open editor fails the same way, because `e.revision` is set only when the editor opens.

### R2-14 CLI edit no-ops and revision formats (polish)
- `bwcui edit <id> <<< '{}'` sends a PUT and bumps `revisionDate` (c1 step 10). Other clients then see a change that never happened.
- A `revisionDate` written with `+00:00` instead of `Z` (the same instant) is reported as "changed elsewhere" (c1 step 14). `splitRevision` trims only `Z`.

### R2-15 History entries with a bad or missing `lastUsedDate` are stored as 1970-01-01 (polish)
- `create` with `{"lastUsedDate":"not a date"}` or with no `lastUsedDate` gives rc 0. The server stores `1970-01-01T00:00:00Z`, and the history then shows 1970. Validate the date or default to now.

### R2-16 Environment and side effects of the CLI (polish)
- `BWCUI_HTTP_TIMEOUT_MS=` (empty) is an error, but an empty `BWCUI_HOME` means "unset". The error also breaks `bwcui generate`, which makes no requests.
- `bwcui generate` creates the data folder and writes `device.json`.
- `BWCUI_HTTP_TIMEOUT_MS=0` disables the timeout, which is undocumented.

### R2-17 The timeout counts only response-body bytes (improvement, from source, not run)
- `FetchTask.drain` updates `last_progress` only when body bytes arrive. A server or middlebox that trickles one body byte every 29 s keeps a request alive forever. There is no overall deadline, and the response body is unbounded (allocating writer).
- This matches the README's wording ("no response bytes for 30 seconds"), so it is a design weakness, not a contract break.

## 3. Not reached / caveats
- R2-02's "hide passwords" collection variant and multi-member organizations: the QA account is the org owner.
- Real sleep and screen lock were not posted; a distributed `com.apple.screenIsLocked` would also lock the user's other Bitwarden apps. Auto-lock was used instead (R2-05).
- `g-window.py` was run end to end once after the interactive session (`qa/logs/r2/g-window.log`): setup, run, clean.
- A stale QA app from round 1 (pid 26581, `tmp/qa/window-home`, old binary) is still running. Killing it was not permitted; the round-2 driver targets its own pid only.

## 4. State left behind
- All `r2:*` items purged. The QA account is back to 10 items. The trashed "Old login" had its notes set and cleared again (`notes: null`), so its revisionDate moved.
- Fixture account: touched only by `tests/cli.sh` and `tests/gui-regress.sh`, which purge their own items.
- `tmp/qa2/gui-home` has its vault timeout set to 1 minute (local only).
