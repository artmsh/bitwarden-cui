# BitwardenCUI QA, round 3 (2026-11-12)

Build under test: uncommitted tree on `de1cb2c`. Every finding was observed on these binaries (`qa/logs/r3/hashes-start.txt`):

| Binary | sha1 (12) |
|---|---|
| `zig-out/bin/bwcui` | `fd514ca930f3` |
| `zig-out/bin/bwcui-harness` | `8094e516765c` |
| `BitwardenCUI.app/.../BitwardenCUI` | `9678c950f2b1` |

Server: `https://vault.example` (Vaultwarden). It was down (HTTP 502) for part of the round; offline unlock and window checks ran during that time. Accounts used:
- `qa-lead-a@` (QA account and org owner).
- `qa-r3-stamp@`, a new throwaway account: an org member with restricted collections, and the target of security-stamp and password-change tests.
- `qa-docs-a@` (3026 items).

Oracle: `bw` in `tmp/qa3/bw`. All window scenarios ran on the visible `.app` with its own `BWCUI_HOME`, driven by pid, OCR and the real pasteboard. Scripts are in `qa/scen/r3/`, logs in `qa/logs/r3/`, screenshots in `qa/shots/r3/`. No product code was changed. **Caution:** running the project suites at the end rebuilt `zig-out`, because `tests/*.sh` call `zig build` themselves. No source file changed after 08:19, so the rebuilt binaries come from the same tree, but the `.app` is now a Debug build (7.1 MB instead of 1.8 MB; `hashes-end.txt`). Rebuild with `-Doptimize=ReleaseSafe` before measuring anything. The only scenario that ran on the rebuilt `.app` is the 10-open autofocus recheck.

## 1. Regression matrix (round-2 findings)

| # | Round-2 finding | Now | Evidence |
|---|---|---|---|
| R2-01 | Fields past the 16th copy the 16th field's value | fixed | fld17/18/19 copy their own values (`r2-01-02.log`) |
| R2-02 | History copy bypasses re-prompt | fixed | the prompt opens, the pasteboard stays empty |
| R2-03 | One Esc closes popup + editor | fixed | generator, Folder, Owner and Match selects each take their own Esc; a dirty editor plus the generator does not arm discard |
| R2-04 | Discard stays armed after more edits | fixed | Esc (warn), type, Esc (warns again), Esc (discards) |
| R2-05 | Lock discards the draft silently | fixed (via ⌘L, the same `lockNow` path as auto-lock) | lock screen: "Unsaved changes discarded" (`w-lock-dirty.png`) |
| R2-06 | Name autofocus only on the first editor | fixed | 13 of 13 ⌘N opens type into Name, including opens after a plain close, an Esc-discard, the generator, an item select and a search (`w-af*.png`, `af10-*.png`, `qa/scen/r3/autofocus.py`) |
| R2-07 | Paste cut at 1024 | fixed | 3000 characters stored (`paste.log`) |
| R2-08 | Signals swallowed with a dirty editor | fixed | TERM, INT and HUP each exit in about 0.2 s, clean or dirty (`signals.log`) |
| R2-09 | ASCII-only search | partly fixed | Ä/Ö work; Latin Extended-B, Ϊ/Ϋ and NFD do not (R3-04) |
| R2-10/11/12/14 | CLI edit/delete/restore/login slips | fixed | `c-cli.log` |
| R2-13 | Conflict footer off screen, no way forward | fixed | Save, Cancel and "Discard and reload" are visible (`cc3-trash.png`) |
| R2-16 | CLI env and side effects | mostly fixed | `generate` still writes `device.json` (R3-08) |
| R2-15, R2-17 | Dates, trickle deadline | not re-run E2E | unit tests in `qa_regressions.zig`; a 1 ms deadline is enforced (`c-cli.log`) |

Project suites on this build: `tests/e2e.sh` 21/21 and `tests/cli.sh` 79/79 (the README's "100 CLI checks"); `tests/gui-e2e.sh` 24/24 and `tests/gui-regress.sh` 59/59 (the README's "83 checks through the window"). Logs: `qa/logs/r3/suite-*.log`.

## 2. New findings

| ID | Sev | Finding | Report |
|---|---|---|---|
| R3-01 | major | Re-prompt does not protect notes: a re-prompt secure note shows and copies its content with no master password | `001` |
| R3-02 | major | "Hide passwords" collection: the editor's eye toggle and ⌘C reveal the password and the TOTP seed | `002` |
| R3-03 | major | Cyrillic, Greek, Armenian, Hebrew, Thai, Arabic, Devanagari, emoji, Latin Extended-B (Ș Ț Ơ Ǆ) and combining marks render invisible. Cyrillic and Greek appear only when a CJK name loads Hiragino, and then with CJK spacing. One long mixed-script name was cut to an ellipsis | `003` |
| R3-04 | minor | Search folding misses Latin Extended-B and Ϊ/Ϋ, and NFC does not match NFD, against the README's "Latin, Greek" | `004` |
| R3-05 | minor | Card brand "American Express" is stored as that label; Bitwarden's value is `Amex`, so `Amex` cards show as "Other" | `005` |
| R3-06 | minor | A revoked session or a password changed elsewhere: sync logs out and deletes the offline copy; a save shows a dead-end "session expired"; offline unlock with the new password gives no hint | `006` |
| R3-07 | polish | Saving an item purged elsewhere shows raw "Cipher doesn't exist"; after reload, a trashed item stays open under All items with an empty list | `007` |
| R3-08 | polish/impr. | Identity linked fields show "Linked to a field"; `generate` writes `device.json`; times are in UTC; no background sync; raw server permission errors | `008` |

## 3. Verified OK this round (negative results)

- GUI edit round trips with a `bw` diff showed no change other than the name for:
  - card: Diners, and Amex when the brand is untouched;
  - identity with an identity-linked field, a boolean field, a nameless field and a null-valued field;
  - login with URI match values 3 and 4, an `androidapp://` URI, a linked password field, a boolean and a TOTP;
  - login with a passkey (fido2Credentials kept);
  - SSH key (key material kept);
  - org item.
  Logs: `roundtrip-1.log`, `roundtrip-2.log`.
- Trashed or edited elsewhere while the editor is open: the save is refused as a conflict and nothing is overwritten.
- Read-only collection: no Edit button, ⌘E is inert, and CLI edit and delete are refused by the server.
- Session revoked: no request hangs; the message is clear.
- 3026-item vault: unlock, list, search ("service 2999" → 1 item) and scrolling were responsive; idle CPU 0.3–0.4 %, RSS 79–83 MB with the vault unlocked.
- CLI: `edit` refuses trashed items, `restore` refuses live ones, `delete --perm` and extra arguments are refused, an empty server is refused with a pointer to vault.bitwarden.com, `vault.example` without `https://` is refused, and notes over the server's limit get the server's sentence.

## 4. Caveats / not reached

- Real sleep, screen lock and user switch were not posted. The Argon2id+WebAuthn account was not driven through the window (covered by `twofactor-e2e.sh`).
- The folder manager dialog (rename/delete) and Settings persistence were reviewed in source only.
- R3-02's TOTP *code* in the detail view stays visible for a hide-passwords member. Whether that should be hidden depends on Bitwarden policy, so it is not reported.

## 5. State left behind

- QA account: all `r3:*` and script-named items were purged; the "Shared Wi-Fi" name was restored; it is back to 10 items. The collections `r3-ro` and `r3-hide` were deleted, and the member was removed from the org.
- `qa-r3-stamp@example.mail`: a new throwaway account (password in the QA environment) holding 2 personal items. It is no longer an org member.
- Local homes: `tmp/qa3/{home,gui-home,stamp-home,big-home,bw}`.
- Project suites were run against the fixture account (their own items only).
