# BitwardenCUI QA, round 4 (2026-11-13)

Build: `77a2f62` (Touch ID; local times, background sync, sidebar; CLI org permissions). The binaries were the same at the start and the end (`qa/logs/r4/hashes-{start,end}.txt`): bwcui `d81fdef019bb`, harness `16a156d24177`, app `e39dc9818bcd`. Project suites were not re-run after the baseline, because `tests/*.sh` rebuild `zig-out`. Server `https://vault.example`, `bw` as the oracle. The real window was driven by pid, HID clicks and OCR. Scripts are in `qa/scen/r4/`, logs in `qa/logs/r4/`, screenshots in `qa/shots/r4/`. No product code was changed.

## 1. Regression matrix

| Finding | Now | Evidence |
|---|---|---|
| M1 editor drops URIs/fields past 16/24 | fixed: 40 URIs and 60 fields survive a username-only GUI edit | `o2-overcap.log` |
| M2 partial `edit` wipes fields | fixed (merges) | `c-regress.log` |
| M3 SSH create loses key material | fixed | `c-regress.log` |
| M4 concurrent processes on one home | fixed: 20 syncs + 5 creates in parallel, 0 failures, `vault.json` parses, no temp files left | `c-conc.log` |
| M5 no network timeout | fixed: a silent TLS peer is abandoned after 30 s with a clear message | `c-timeout.log` |
| M7 `>>` truncates | fixed | `c-regress.log` |
| M8 panics on bad type, field type, match or linkedId | fixed: usage errors, rc=1 | `c-regress.log` |
| M9 CLI over plain http | fixed: refused before any request | `c-regress.log` |
| m4 create ignores passwordHistory | fixed | `c-regress.log` |
| m7 empty folder name | fixed | `c-regress.log` |
| p2 generate validation | fixed | `c-regress.log` |
| R3-05 Amex | fixed: stored and shown as `Amex` | `c-regress.log` |
| R3-08 `generate` writes `device.json` | fixed (no home created) | `c-regress.log` |
| README check counts | hold: CLI 21+91=112; window 24+76+24+59+15+23=221 | `qa/tdd/75-*.log`, `baseline-*.log` |

R3-03, R3-04, R3-06 and R3-07 were not re-run E2E this round. `tests/gui-r3.sh` (76/76) covers them.

## 2. New findings

| ID | Sev | Finding | Report |
|---|---|---|---|
| R4-01 | major | ⌘P and ⌘T copy the password and TOTP that a "Hide passwords" collection hides. The view also shows the live TOTP code | `001` |
| R4-02 | major | A GUI edit cuts every value at its first NUL character (password, notes, URI, custom field), including fields the user did not touch. A name starting with NUL makes the item uneditable | `002` |
| R4-03 | polish | With `touchid.json` gone, the Touch ID button says "the fingerprints or the account's keys changed" | `003` |
| R4-04 | improvement | The list subtitle of a hide-passwords card shows `*1111` from the hidden number | `004` |

Source-only observations (not reproduced E2E, because a sync on this server takes about 0.8 s):
- While a background sync runs, Save in the editor reports "Another change is still being saved", which is wrong when the work is a sync (`editor.zig:706`).
- The Touch ID switch in Settings ignores a flip while the worker is busy: `if (flipped and !app.busy())`. The switch snaps back with no message.
- Confirm in the re-prompt dialog and "Move to trash" in the confirm dialog drop the job when `submit` fails (`_ = app.submit(j)`).

## 3. Verified OK (negative results)

- **Touch ID** (forged no-finger enclave key): the prompt at launch unlocks once. After ⌘L there is no automatic prompt, and the button (HID click) unlocks. `bwcui login` as another account over an enrolled home deletes `touchid.json`; `Session.login` logs out on an account change. A same-account re-login keeps the enrollment by design.
- **Hide-passwords member**: on the card, ⌘P, ⌘T and ⌘U copy nothing. In the editor, the number and code are disabled with "Hidden by your organization". The CLI refuses to set hidden values, and a name, notes or username edit keeps the owner's secrets (`member-edit.log`). Changing only a visible text field is refused as "may not set fields", which is strict but safe.
- **Locale dates**: en_US, ar_SA (Hijri), th_TH (Buddhist era), ja_JP@japanese (Reiwa), my_MM, dz_BT, bo_CN, ru_RU and he_IL all show readable dates. The app has only English resources, so month names stay English and only the region conventions apply. In any locale, `bwp_format_date`'s 96-byte buffer is exceeded only by Dzongkha (142 bytes, which falls back to UTC). It cannot happen while the UI is English-only.

## 4. Test-harness notes (not product bugs)

- `pidtool key` knows `esc`, not `escape`. Earlier scripts that sent `escape` sent nothing. All of them are fixed in `qa/scen/r4`.
- A pid-posted click on "Unlock with Touch ID" does nothing, but an HID click (`gclick`) works. Use HID clicks for lock-screen buttons.

## 5. State left behind

- Deleted: QA account items `r4c:*`; `qa-docs-a@` items `r4n nul` and `r4o overcap`; the four `r4m:*` items in the fixture org. No forged `touchid.json` remains.
- Left: the edit history on `qa-docs-a@`'s "(no name)" and "x" items is unchanged (nothing was saved there). `tmp/qa4/gui-home` is logged in as `qa-r3-stamp@`. The fixture org's hidden-passwords and read-only collections (from `tests/fixtures/add_member.py`) were used and left as they were.
