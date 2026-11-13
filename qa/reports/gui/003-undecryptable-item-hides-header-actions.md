# An undecryptable item hides the header action buttons

- Severity: minor
- Area: item view
- Expected: an item whose key this account cannot unwrap shows the banner
  "This item could not be decrypted", keeps a readable placeholder name, and
  keeps its header actions in place, so the item can still be trashed from
  the window.
- Actual: the banner is drawn correctly, the list row and the detail header
  show "[decryption error]" instead of a name, and - exactly as in finding
  001 - the detail header action buttons are gone: the placeholder text is
  laid out with no width clamp and pushes Edit/trash off the right edge.
  No crash, no garbage glyphs, no plaintext leak.
- Repro:
  ```sh
  source qa/harness-gui/env.sh
  python3 -I qa/harness-gui/build_corpus.py decrypt
  zsh qa/harness-gui/run.sh decrypt shots --home $PWD/tmp/gui/state
  tesseract tmp/gui/runs/decrypt/04-login-item.png - --psm 3
  ```
  The corpus creates items with a valid item-key EncString that wraps 64
  random bytes: the cipher loads but its field ciphertext cannot be
  decrypted, which is what a vault synced under a different key order looks
  like.
- Evidence:
  - `qa/logs/gui/evidence/decrypt-error-item.png` - the item view of a
    foreign-key item: banner present, title "[decryption error]", no header
    buttons.
  - `qa/logs/gui/evidence/decrypt-error-list.png` - the same item in the
    list, with the placeholder name and no crash.
  - `qa/logs/gui/b11-decrypt.log`; boxes in
    `tmp/gui/runs/b11-decrypt/analyse.txt`.
- Notes: this is finding 001's root cause reached by an ordinary vault state
  (a sync with an item encrypted for another key set), not an exotic long
  name - so it is more likely to be met in practice. The alert and the list
  row are correct; only the header layout is wrong.
