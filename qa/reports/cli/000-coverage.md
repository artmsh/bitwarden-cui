# CLI E2E coverage — task-1 (cli-e2e)

Area: `zig-out/bin/bwcui` against the live Vaultwarden at `https://vault.example`, with the
official `bw` CLI (2026.10.1) as oracle. Account: QA-owned `qa-lead-a@example.mail`
(BWCUI_HOME under `tmp/cli/`, `BITWARDENCLI_APPDATA_DIR=tmp/cli/bw-home`).

Findings: 001-009 in this directory (2 major, 1 major, 3 minor, 3 polish/improvement — see each file).

## How to re-run

```sh
cd /Users/art/projects/bitwarden-cui
source tmp/cli/env.sh                       # BWCUI, BWCUI_HOME, bw appdata, QA creds
export BW_SESSION=$(cat tmp/cli/work/bw-session)   # or: bw login "$QA_EMAIL" "$QA_PASSWORD" --raw
ROOT=$PWD zsh qa/scen/cli/b10-evidence.sh   # consolidated: oracle diff, SSH loss, partial-edit loss, concurrency
ls qa/scen/cli/                             # b1..b15 scenario batches, lib.sh, cleanup.sh
```

Each `bN-*.sh` writes its log to `qa/logs/cli/bN-*.log`.
`qa/scen/cli/cleanup.sh` + `qa/scen/cli/cleanup2.sh` remove the QA items/folders the batches
create (keep the 9 live + 1 trashed fixture items and the Work/Personal folders). After the
run the account was restored to the fixture state and the full read oracle diff was re-run:
live 9/9 and trash 1/1 identical.

## Matrix and results

| Batch | Area | Checks | Result |
|---|---|---|---|
| b1 | item types end-to-end: login (unicode/emoji/CJK, 128-char password, 7 URI match values, favorite, reprompt, folder), 12k-char note (server 10k limit, clean error), card, identity (all 18 fields), SSH key, minimal login; oracle read-back for each | 6 create + 6 oracle | login/card/identity/minimal exact match in bw; **SSH key loss → 001**; 12k notes rejected by server with its own message (limit is 10k *ciphertext*, same for bw) |
| b2 | adversarial draft JSON: unknown fields, null vs missing, wrong types (name:12345, type:"1", favorite:"yes"), type 0/99/missing, login-on-card, duplicate custom fields, linkedId 100/300-305/999, 24 custom fields, 20 URIs, whitespace/empty name, nonexistent + non-UUID folderId, org id without/with bogus collections, collectionIds on personal item, 9000-char notes + 5000-char field, URI-only login | 22 | server validation is the backstop; silently coerced: type missing→1, type "1"→1, reprompt "1"→1, invalid linkedId→null (server-side); bad folder → `Invalid folder`; bogus org → `MissingOrgKey`; personal+collectionIds ignored; 9000-char notes fails (ciphertext limit) |
| b3 | CLI validation/UX: no args, unknown command, generate (0/1/128/2^32/abc/missing value/junk args/words 2..25), parse-callback variants, webauthn-url usage, login arg problems, totp (no arg/bad id/absent), delete/restore/edit arg errors, create with empty/garbage/array/null stdin, edit bad/nonexistent id, delete/restore nonexistent, dump with extra arg | 33 | exit codes 1 or 134 as described in 003/005/006; no hangs |
| b4 | malformed numeric casts (10 cases), TOTP on garbage seed / no seed / card / otpauth / bare base32, folder-create empty/whitespace/duplicate/500-char/unicode | 26 | **panics → 003**; TOTP errors are correct but bare (`error: InvalidTotp`) → 006; folders: all accepted (bw accepts the same) |
| b5 | edit semantics: SSH key edit, partial draft, bw oracle partial, org item edit (collectionIds), type change, trashed item edit, folder move in/out | 9 | org edit keeps collectionIds and passes oracle; trashed edit works; folder move works; type change clean error; **partial draft loss → 002** |
| b6 | sync/offline/state: offline `dump-cached` (unreachable server), offline sync/dump, wrong/missing BWCUI_PASSWORD, corrupt account.json (empty/invalid/array/missing fields), corrupt vault.json (online+offline), BWCUI_HOME nonexistent/nested/file/read-only, HOME fallback, 3× logout/login cycles, file permissions, server URL forms (empty, no scheme, trailing slash, unreachable, bad email, uppercase email) | 30 | offline cached dump works and equals the online dump byte-for-byte (41 items at the time); corrupt account.json degrades to "not logged in" (006); state files are 0600 in a 0700 dir; uppercase email and trailing-slash server normalise correctly; a scheme-less URL is treated as unreachable rather than an error |
| b7 | concurrency: 5 rounds × 10 concurrent syncs, 3 rounds of login+sync+dump+folder-create, 2 concurrent edits, read-only home with a valid account | 50 sync + 12 mixed + 4 | **spurious `sync failed: FileNotFound` → 004** (7/50, 10/25); vault.json stayed parseable in this window; concurrent edits are last-writer-wins (009) |
| b8 | follow-ups: read-only home writes, immutable vault.json/account.json, TOTP parity with bw (9 seeds incl. SHA256/SHA512/period 60/7, steam, digits 1/7/8, lowercase, spaced, uppercase URI), dump schema vs bw | 9 TOTP + 6 + schema | TOTP matches bw for every valid seed (only the invalid `period=0&digits=0` differs); immutable state files produce `PermissionDenied`; **dump schema → 007** |
| b9 | trash lifecycle: delete twice, restore twice, permanent delete, permanent again, restore/edit/totp after permanent; org items created/edited/deleted/restored via bwcui (collectionIds, fields) | 17 | all correct; org item create with real collection matches bw; bogus collection rejected by server; personal item's collectionIds ignored |
| b10 | consolidated evidence: full oracle diff (51 live + 1 trashed items), SSH create repro, partial edit repro, 25 two-way concurrency attempts | 4 sections | live+trash oracle diff identical after normalisation (except sshKey null vs "" on the bwcui-created empty SSH item); all findings reproduced |
| b11 | oracle: partial JSON through `bw edit item` vs `bwcui edit` (control) | 2 | bw merges, bwcui wipes → confirms 002 |
| b12 | remaining faces: 7× password change (history cap), passwordRevisionDate preserved/changed, URI match + unicode URIs + uriChecksum, create with draft passwordHistory, secureNote.type, flags on create, secure note with login sub-object, >1 MiB stdin, bogus folderId on edit | 12 | history capped correctly at 5, passwordRevisionDate behaves, URI checksums written, flags honoured, **draft passwordHistory dropped → 008**, >1 MiB stdin → `error: StreamTooLong` (006) |
| b13 | parse-callback / webauthn-url (no network): valid/invalid assertions, error param, Duo code/state rules, foreign/uppercase scheme, bad percent escapes, empty/2MB stdin, URL round-trip decode, SIGPIPE on `dump | head` | 16 | all validation behaves as documented; oversized stdin bare `error: StreamTooLong` (006); SIGPIPE clean |
| b14 | cross-client: bw-side create/delete/restore seen by bwcui sync, collectionIds change via edit (both clients ignore), bwcui edit racing a bw edit | 10 | server changes propagate; **stale edit silently reverts the other client → 009** |
| b15 | non-modeled field preservation: fido2Credentials (passkey) through edit, attachment metadata through edit, org flags through edit | 3 | all preserved (raw server cipher checked); good news, no finding |

Total: ~285 individual checks/runs. No product code was modified; the only writes were
under `qa/` and `tmp/cli/`.

## Things checked that were NOT defects

- Login: uppercase email, trailing-slash and no-path server URLs, wrong password (WrongPassword), missing BWCUI_PASSWORD, corrupt account.json → "not logged in" (message quality is 006).
- Offline: `dump-cached` works against an unreachable server and equals the online dump.
- TOTP: 8 valid seed forms match `bw get totp` exactly (base32, spaced, lowercase, otpauth SHA1/256/512, digits 1/7/8, period 7/30/60, steam, uppercase URI).
- Password history: capped at 5, newest first, hidden-field changes recorded; passwordRevisionDate preserved when the password is unchanged and updated when changed.
- URI checksums are written on create and edit; URI match values (null, 0..5) survive.
- Org items: create with collections, edit (collectionIds preserved), delete, restore all match the server/bw.
- Passkeys (fido2Credentials), attachment metadata, SSH key material on *edit*, folderId, favorite, reprompt all preserved.
- State files are 0600 in a 0700 dir; logout removes account.json and vault.json.
- `dump | head` exits cleanly (no SIGPIPE failure).