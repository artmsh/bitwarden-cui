# BitwardenCUI — QA report (alpha, 2026-11-11)

Independent end-to-end QA of the BitwardenCUI macOS client (commit `de1cb2c`)
against a live Vaultwarden (`https://vault.example`), with the official Bitwarden
CLI `bw 2026.10.1` and `Bitwarden.app 2026.10.4` as references.

**No product code was changed, and no fixes were prepared.** Everything below is
observation with a reproducible command and a log.

---

## 1. Scope and method

| Stream | What | Where |
|---|---|---|
| **Live CLI E2E** | `zig-out/bin/bwcui` against the server, `bw` as oracle: item types, adversarial drafts, validation, sync/offline, concurrency, preservation of fields | `qa/reports/cli/` |
| **GUI E2E (hidden window)** | the real GUI code driven by `bwcui-harness` (in-process screenshots, clicks through CUI's own input API) over 17 crafted vault corpora | `qa/reports/gui/` |
| **Security** | TLS/certificate matrix, clipboard lifecycle, lock/quit, secret exposure in memory/files/argv, 2FA callbacks, error UX | `qa/reports/sec/` |
| **Docs vs behaviour** | 88 claim rows from README/COMPARISON/SECURITY checked one by one, plus generator/TOTP conformance and robustness | `qa/reports/docs/claims-audit.md` |
| **Visible window** | the shipped `.app` on the real display: OCR-driven clicks/keycodes, the real pasteboard, real first-click/focus behaviour | `qa/reports/window/` |

Baseline (the project's own suites, re-run first): `tests/e2e.sh` 21/21,
`tests/gui-e2e.sh` 24/24, `memscan` PASS, `present` 5/5, `tls-trust` 4/4,
`quit-clipboard` 5/5, `autolock` locked 60.09 s after the last activity.
All still green — everything below is what they do not cover.

Totals: **30 findings** (9 major, 12 minor, 4 polish, 1 improvement, plus 4
verification records), **56 scenario scripts**, **107 logs**, **16 evidence
screenshots**. Index: `qa/reports/findings.json`.

---

## 2. Major findings

### M1. The editor silently drops websites and custom fields it cannot hold
`qa/reports/window/001-editor-drops-excess-uris-and-fields.md`
The item editor has fixed buffers of **16 websites and 24 custom fields**
(`src/gui/editor.zig`, `max_uris`/`max_custom`). Opening an item with 18
websites and 26 fields, changing only the username and pressing Save deletes the
extra two of each **on the server**, with no warning. `bw get item` before/after
shows `uris 18 → 16`, `fields 26 → 24`. Combined with M2 this means a user can
lose data just by editing an item. Repro: `qa/bin/mk_overcap.py` +
`qa/scen/window/02-editor-overcap.py`.

### M2. `bwcui edit` with a partial item JSON wipes fields (official `bw` merges)
`qa/reports/cli/002-edit-partial-draft-erases-fields.md`
A draft containing only the fields to change erases everything else (username,
password, TOTP, URIs, custom fields) and pushes the erased passwords into
`passwordHistory`. `bw edit item` with the same payload merges from the stored
item. Any script that follows the obvious "read, change one field, write" pattern
with a partial object destroys credentials.

### M3. `bwcui create` loses all SSH key material
`qa/reports/cli/001-ssh-key-create-drops-key-material.md`
Creating a type-5 item sends `sshKey: {}`; the server stores `sshKey: null` and
`bw get item` shows three empty strings. Exit code 0, no warning. Reading and
editing an existing SSH key is fine, so only creation is affected.

### M4. Two processes on one `BWCUI_HOME` fail and can mix `vault.json`
`qa/reports/cli/004-concurrent-processes-file-not-found.md`
`Store.write` uses one fixed temp name (`.vault.json.tmp`). With the GUI open
and the CLI on the same home — the documented setup — 10 of 25 concurrent syncs
failed with `sync failed: FileNotFound` (7/50 at 10-way). A successful server
mutation can be reported as a failure, and the shared temp path can leave a
mixed `vault.json` behind.

### M5. No network timeout anywhere
`qa/reports/sec/002-no-network-timeout.md`
The HTTP client uses `timeout: .none`; `src/api.zig` never overrides it. A silent
server still has the CLI waiting after 45 s, a blackholed connect after 20 s.
The GUI uses the same client, so "Log in" spins forever with no way to tell a
frozen app from a slow network.

### M6. A long item name pushes Edit and trash off screen
`qa/reports/gui/001-long-item-name-hides-header-actions.md`
The detail header lays the name out unclamped (`nowrap` without a width), so a
200-character name runs the header past the window edge; word-OCR finds no
"Edit" at all while every normal item has it at the same x. ⌘E still edits, but
"Move to trash" is unreachable from the window. The same happens for an item that
cannot be decrypted (`qa/reports/gui/003`).

### M7. The CLI truncates files opened in append mode
`qa/reports/docs/001-cli-append-truncates-files.md`
`bwcui dump >> vault.jsonl` destroys the file: Zig 0.17's `File.Writer` is
positional for seekable fds, so every write goes to offset 0. Any log/backup
script that appends CLI output silently loses data.

### M8. The CLI panics on out-of-range item `type`
`qa/reports/docs/002-cli-panics-on-bad-item-type.md` (also `qa/reports/cli/003`)
`{"type": -1}` (also 256, 65536, 4294967296, field type -1, negative `linkedId`,
URI `match` out of range) aborts with a Zig panic and exit 134 instead of a usage
error. A crash is not exploitable here, but it is a crash on user input.

### M9. The CLI accepts a plain-http server and puts the login hash on the wire
`qa/reports/sec/006-plaintext-http-credentials.md`
The GUI refuses a non-https address; the CLI does not. Against a local cleartext
server it POSTs `/identity/connect/token` with
`password=<base64(masterPasswordHash)>` — a password-equivalent value that a
network attacker can replay. Repro: `qa/scen/sec/plaintext_http.py`.

---

## 3. Minor findings

| # | Finding | Report |
|---|---|---|
| m1 | Lock does not clear the system pasteboard: the copied secret (and its pending timer) survives `⌘L`, and with "clear after: never" it survives the lock entirely | `sec/005` |
| m2 | Every transport failure prints the same opaque `Network` (trailing space, empty detail) — connection refused, unknown host, handshake failure and the documented TLS 1.2+ECDSA limitation are indistinguishable, in the CLI and in the window | `sec/003`, `docs/003` |
| m3 | Escape does not close the item editor and a click outside does nothing; ⌘W/⌘Q then quits and discards the typed draft without asking | `window/003` |
| m4 | `bwcui create` ignores `passwordHistory` in the draft (`bw create item` stores it) | `cli/008` |
| m5 | A `bwcui edit` racing another client silently reverts that client's write (no conflict detection, revision date not enforced by Vaultwarden) | `cli/009` |
| m6 | The TOTP countdown ring hard-codes a 30 s period: a 60 s seed shows the wrong fraction | `docs/004` |
| m7 | `folder-create` accepts an empty name (blank sidebar row) and 10 000-char names; the GUI validates, the CLI does not | `docs/006` |
| m8 | `shots` harness runs are not reproducible: 2 of ~45 locked mid-run and still exited 0, silently producing wrong screenshots (may be the documented lock-on-sleep path; the harness should assert its end screen) | `gui/002` |
| m9 | The 2FA connector error path can print `bwcui: connector reported:` with nothing after it (`?error=`) | `sec/008` |

## 4. Polish / improvements

| # | Finding | Report |
|---|---|---|
| p1 | Bare Zig error identifiers on many failure paths (`UnexpectedEndOfInput`, `InvalidTotp`, `NotDir`, `StreamTooLong`, `BadPathName`); a corrupt `account.json` looks like "not logged in" | `cli/006`, `docs/007` |
| p2 | `generate` accepts nonsense: `--length 0` silently yields 5 chars, a missing value is ignored, `--method 99` is sent verbatim, `--length 4294967296` prints `error: Overflow` | `cli/005` |
| p3 | A spaces-only item name renders as a blank row/header; a newline in a name breaks the fixed-height list row | `docs/005` |
| i1 | `bwcui dump` is not the `bw get item` shape it claims (no `object`, `creationDate`, `attachments`, `deletedDate`, `login.passwordRevisionDate`, `fido2Credentials`) | `cli/007` |

---

## 5. Verified correct (negative results, so they are not re-tested)

These were exercised hard and behaved correctly; each has a log:

- **Read path end to end (visible window, real pasteboard, `bw` oracle):**
  username, password, TOTP (RFC 6238 at the click instant), both websites,
  multi-line notes, text and hidden custom fields — all values exact; the
  password copy carries `org.nspasteboard.ConcealedType` and non-secrets do not;
  the copy clears after 30.5 s with the default 30 s setting. `window/002`.
- **TLS/certificate validation: 29/29, no bypass.** Self-signed RSA/ECDSA
  (TLS 1.3), untrusted CA with a valid leaf, expired, not-yet-valid, SAN
  mismatch, name-constrained intermediate, IP-literal URL, TLS 1.2 RSA — all
  refused with macOS's own reason, in the CLI and in the login window; trusted
  chains match hosts correctly (case, trailing dot, wildcard).
  `sec/001`.
- **Clipboard lifecycle: 17/17.** Concealed marker only for secrets, timed
  clear, a foreign overwrite is not stomped, a second copy survives the first
  timer, quit and SIGTERM/SIGINT/SIGHUP clear the secret. `sec/004`.
- **Lock/quit/store hygiene: 33/33.** Signals exit cleanly in ~0.3 s, SIGKILL
  mid-login and mid-sync leave no temp/partial files, the store is 0700/0600
  through login→sync→logout, no plaintext secret in any store file, no core on
  SIGABRT, live `vmmap` shows the process shrink after lock, memscan PASS.
  `sec/007`.
- **GUI screens (hidden harness):** layout and secret masking for all five item
  types, sidebar filters/counts/Org badges, subtitles, empty states, "Offline
  copy" and the sync-failure toast, real CJK/emoji glyphs, long values wrapping
  everywhere except the header (M6), reprompt masking, editor/generator/settings
  layout, legible dark theme, pixel-identical repeat runs on 8/10 screens.
  `gui/000-coverage.md`.
- **CLI item content:** a full read oracle diff is identical for every live and
  trashed item; TOTP matches `bw` for 8 seed forms; password history caps at 5
  with the right `passwordRevisionDate`; an edit preserves passkeys, attachment
  metadata, SSH key material, URI checksums/match, collection ids, folder,
  favourite and reprompt. `cli/000-coverage.md`.
- **2FA:** WebAuthn connector leg, Duo redirect (including the ambiguous `|`
  refusal) and `parse-callback` fuzzing (30/30), a replayed assertion rejected.
  `sec/008`.
- **Docs:** 88 claims audited — 75 hold (26 of them verified from source only),
  11 are unverifiable here (they need a ReleaseSafe build, a visible window or a
  keychain change), **1 stale** (README says "24 checks through the window";
  `tests/gui-e2e.sh` has 26), 1 wrong in an earlier tally that turned out to be
  the TOTP ring finding. No claim was found to be outright false.
  `docs/claims-audit.md`.

---

## 6. Things QA could not reach (honest gaps)

- The `trust-settings.sh` path (login-keychain trust changes) needs interactive
  password prompts; not run.
- A full Duo login needs a Duo tenant; only the redirect leg is covered.
- Real display sleep / user switch (the notifications were posted synthetically;
  the live app did lock).
- A ReleaseSafe build's memory/time figures (README/COMPARISON numbers) — the
  builds here are Debug.
- The hidden harness only has 5 fixed modes, so search matching, filter
  switching, reveal toggles and the password-history accordion were reached only
  through the visible window (partially), not systematically.

## 7. State this QA left behind (cleanup notes)

- **Product repository:** untouched. `git status` shows only `qa/` (new) and
  `README.md` (untracked in this checkout, not modified by QA). Nothing under
  `src/`, `tests/`, `build.zig`, `vendor/` or `zig-out/` differs.
- **Test server (`vault.example`):** several throwaway QA accounts exist
  (`qa-lead-a@`, `qa-window@`, `gui-e2e-a@`, `gui-e2e-b@`, `qa-docs-a@`), one of
  them (`qa-docs-a@`) holding ~3000 synthetic items created for the
  large-vault measurements. They are disposable and independent of the
  project's fixtures.
- **Project fixture account** (`bwcui-pbkdf2@`): the GitHub item was restored to
  the canonical `tests/fixtures/populate.sh` shape with
  `qa/bin/restore_fixture.sh` after the last QA run (a prior run had left it
  with rotated values and extra history). The project suites were then re-run
  and are green: `tests/e2e.sh` **21 passed, 0 failed**, `tests/gui-e2e.sh`
  **24 passed, 0 failed**.
- **Local state:** all QA homes are under `tmp/qa`, `tmp/cli`, `tmp/gui`,
  `tmp/docs`, `tmp/sec`, `tmp/window`. `~/Library/Application Support/BitwardenCUI`
  was never used except as an observation target (no writes).
- **Beware:** `tests/e2e.sh` and `tests/gui-e2e.sh` themselves push password
  history onto the fixture GitHub item (up to the 5-entry cap) — that is the
  project's own behaviour, not QA's.

## 8. How to reproduce anything here

```sh
cd /Users/art/projects/bitwarden-cui
source tmp/qa/env.sh            # server, QA account, workspace-local zig caches
qa/PLAYBOOK.md                  # ground rules, credentials, how each tool works

# project baseline
SECRETSPEC_REASON="bitwarden-cui QA" secretspec run --profile default -- tests/e2e.sh
# the new streams
zsh qa/scen/sec/tls_matrix.sh
python3 qa/scen/window/01-read.py
ROOT=$PWD zsh qa/scen/cli/b10-evidence.sh
source qa/harness-gui/env.sh && zsh qa/harness-gui/batch.sh overcap-fields x shots
```