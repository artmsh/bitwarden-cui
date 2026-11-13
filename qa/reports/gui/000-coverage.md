# GUI E2E coverage (bwcui-harness) - what was run, what passed, what the harness cannot reach

Area: `src/gui/*` driven headlessly with `zig-out/bin/bwcui-harness` (the real
GUI code on a hidden window, frames stepped by hand, PNG screenshots).
Server: https://vault.example. Oracle: the official `bw` CLI.

Everything below ran against my own throwaway account
`gui-e2e-a@example.mail` and its organization "GUI E2E Org", with all state
under `tmp/gui/`; nothing outside `qa/` and `tmp/gui/` was touched and
`~/Library/Application Support/BitwardenCUI` was never used.

## The harness contract (src/harness.zig)

The binary has five fixed modes. `shots <dir>` is a **script** that always
does the same thing: lock screen, unlock+sync, vault, ↓, pick the first
login with a TOTP, trash filter, ⌘N editor, ⌘G generator, ⌘, settings, ⌘L,
resize. It marks eight PNGs plus a couple of extra ones. So the only way to
change *which* item a shot lands on is to change the server-side vault:
items are sorted by name, and the script picks `items[0]`, the first login
with a TOTP, etc. I built a fixture tool that writes items in the exact
official ciphertext shape (per-item key wrapped with the user/org key,
per-field EncStrings with MACs, URI checksums, `encryptedFor`,
passwordHistory) so the app syncs them exactly as it would a real vault:

- `qa/harness-gui/fixture.py` - login/sync/create item/folder/corrupt key/dump
  against the server with pyca/cryptography (independent of the Zig code).
- `qa/harness-gui/build_corpus.py` - 17 named corpora (see below).
- `qa/harness-gui/run.sh` - prepare a BWCUI_HOME with the CLI (`bwcui login`),
  copy it, run one harness mode on the copy, OCR every PNG.
- `qa/harness-gui/batch.sh` - corpus + run + analyse in one go.
- `qa/harness-gui/analyse.py` - OCR word boxes (tesseract TSV), overlap and
  edge-clipping detectors, ImageMagick pixel metrics, `--diff` for two runs.

Oracle check: after every corpus build, `bw sync && bw list items` reads
every fixture item (names, custom fields, TOTP, password history, attachment,
organization item) - the corpus is representative of a real vault.

## Batches run

| label | corpus | mode | result |
|---|---|---|---|
| b02-full | full (13 items, every type, 3 folders, org item, attachment, 3-entry history, trash) | shots | 10 PNGs, no harness error |
| b03-card / b04-card | one card | shots | 10 |
| b04-identity | one identity (all 18 fields) | shots | 10 |
| b04-note | one secure note | shots | 10 |
| b04-ssh | one SSH key (RSA, long) | shots | 10 |
| b05-empty | no items, no folders | shots | 10 |
| b05-folders | folders only, one empty | shots | 10 |
| b05-long | 200-char name, 500-char URL, 40-line notes, 1000-char password | shots | 10 |
| b05-unicode | CJK/emoji/accented name, username, password, URL | shots | 10 |
| b06-reprompt | one reprompt-protected login | shots | 10 |
| b06-history / b06-attachments / b06-passkey | history / attachment / passkey corpus | shots | server hiccup, superseded |
| b07-overcap | 18 websites + 26 custom fields | shots | spurious lock (finding 002) |
| b09-rw-overcapfields | 26 custom fields, shaped for the rw flow | rw | rw.json + 4 PNGs, completed |
| b11-decrypt | 2 foreign-key items + 1 normal | shots | 10 |
| t1..t4 | full-ish state, same BWCUI_HOME, 4 back-to-back runs | shots | 3 OK, 1 spurious lock |
| dark | same state, HARNESS_THEME=dark | shots | 10 |

Logs: `qa/logs/gui/<label>.log`, OCR: `tmp/gui/runs/<label>/ocr.txt`,
box analysis: `tmp/gui/runs/<label>/analyse.txt`,
evidence copies: `qa/logs/gui/evidence/`.

## Verified OK (negative results - no finding filed)

- **Item view for every type.** Card (cardholder, brand, masked number,
  expiration month/year, masked security code), identity (title..country, SSN,
  passport, licence), secure note (multi-line notes), SSH key (private key
  masked, public key, fingerprint) all render their sections, masked secrets
  show the eye/copy controls and the "Item details"/"Item history" sections,
  no overlapping text, no clipped values.
- **Vault list.** All/Login/Card/Identity/Secure note/SSH key/Folders (incl.
  "No folder")/Collections/Trash, counts in the sidebar badges match the list
  footer ("N items"), org rows carry the "Org" trailing badge, favorites get
  the star, subtitles are the official ones (card "Mastercard, *4444",
  identity "Ada Lovelace", SSH fingerprint).
- **Empty states.** Empty vault: "No items" + "Choose an item on the left";
  Trash: "Trash is empty"; the details pane says "No item selected" with the
  ⌘N hint. All three in b05-empty/b05-folders.
- **Offline / sync failure.** A state whose sync could not reach the server
  shows "Offline copy" in the status line and the last cached items, plus a
  "Sync failed / Failed: Network" toast - the offline-copy label in the
  README holds. (b05-folders; evidence `offline-copy-sync-failed.png`.)
- **unicode/CJK.** A name of "AAA 日本語のパスワード ✓" and "AAA Emoji 🔐🗝️🚀"
  renders in the list and the detail header (CJK fallback font loads through
  `App.needCjk` once a CJK name appears), the accented/Cyrillic values render
  in fields, and the CJK/emoji URL renders under Websites.
- **Long values.** A 1000-char password stays masked; a 40-line note wraps
  inside its card; a 500-char URL wraps instead of overflowing the pane;
  the list truncates a 200-char name to "Looo..." with an ellipsis. Only the
  detail *header* is broken (finding 001).
- **Reprompt items.** Password and TOTP of a `reprompt:1` item are masked
  ("••••••••", "••• •••") with the lock icon and no reveal; username and the
  history dates still show. No secret is printed anywhere.
- **Decrypt errors.** A foreign-key item shows the danger banner "This item
  could not be decrypted / Its key does not match this account or
  organization", the placeholder name in the list and the header, field values
  "[decryption error]", and the app does not crash. (b11-decrypt;
  `decrypt-error-item.png`.)
- **Editor (new login).** Name/Username/Password/Authenticator key/Websites/
  Folder/Owner/Favorite/re-prompt/Notes/custom fields all visible, password
  strength meter, Cancel/Save footer, no clipping at 1100x720.
- **Generator.** Both modes; password mode shows the result, length slider
  "Length 20", A-Z/a-z/0-9/special checkboxes, minimums, avoid-ambiguous;
  footer "Close".
- **Settings.** Lock timeout (15 minutes), lock-on-sleep switch, clipboard
  timeout (30 seconds - confirmed in the OCR word boxes, my first read of the
  psm 3 dump missed that it is on the next line), theme segmented control
  (System/Light/Dark), renderer select, version + server line, "Done".
- **Dark theme.** HARNESS_THEME=dark renders every screen legibly (mean
  luminance 0.55 vs 0.99, text OCRs; the same layout).
- **Serial runs.** Two `shots` runs on the same state are pixel-identical on
  8 of 10 screens; the TOTP code and the random generator output differ by
  design. No nondeterminism from the renderer itself.

## What the existing harness modes cannot reach

These need a new mode (or a change to the script in src/harness.zig); I did
not hack around them:

1. **Filter clicks.** `shots` never clicks a sidebar filter (only sets
   `app.vault.filter = .trash` in code for one shot). Favorites/Card/
   Identity/Note/SSH/Folders/No folder/Collections per-filter screens were
   therefore only seen via their counts and by corpus manipulation, not by
   clicking.
2. **Search.** No mode types into the search field. Search matching rules
   (name vs username vs URI vs notes, case, unicode) are untested through the
   window. `rw` does one `search("GitHub")` but does not report the result
   list.
3. **Selection persistence.** Switching filters and checking what stays
   selected needs two clicks the script does not make.
4. **Reveal toggles.** `vw.requestSecret(app, cph, .reveal = ...)` is called
   only by `memscan`; `shots` never clicks an eye button, so "hidden vs
   revealed" and the re-prompt dialog itself were not captured. (Reprompt
   *masking* was verified from the static shot.)
5. **Password-history accordion.** It is collapsed and the script never
   clicks it. A corpus item with 3 history entries was built but the expanded
   state is unreachable.
6. **Passkey hint / attachments hint.** The corpus can hold them (the
   attachment upload works through `bw create attachment`), but the item
   picked by `shots` is decided by sort order; an item with a passkey needs
   to be the first login *with a TOTP* to be shown, and that combination is
   reachable but I ran out of time before writing that corpus.
7. **Window sizes.** The script only resizes after locking (shot 10 is always
   the lock screen), so 860x520 (the minimum) and large windows are not
   captured with the vault open.
8. **Error states of login/unlock.** `login-error` needs HARNESS_SERVER and
   an empty BWCUI_HOME; the wrong-password lock screen is only reachable
   through `memscan`/a manual wrong password, and `shots` cannot be pointed
   at a wrong password.
9. **Autolock timing and memory** are covered by tests/autolock.sh and
   tests/memscan.sh (baseline), not by me.

## Findings from this work

- `001-long-item-name-hides-header-actions.md` - major: a 200-char item name
  pushes Edit/trash off screen (header title has no width clamp).
- `002-shots-run-not-reproducible-spurious-lock.md` - minor: 2 of ~45 `shots`
  runs locked mid-run and still exited 0; cause not provable from this
  sandbox (`log show` is blocked), could be the documented lock-on-sleep
  behaviour or a spurious notification.
- `003-undecryptable-item-hides-header-actions.md` - minor: same root cause as
  001, reached by an item whose key cannot be unwrapped.
