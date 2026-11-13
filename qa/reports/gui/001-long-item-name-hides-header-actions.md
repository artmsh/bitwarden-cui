# A long item name pushes the Edit and trash buttons out of the item header

- Severity: major
- Area: item view
- Expected: the item header (type icon, name, type label, favorite/reprompt
  icons, Edit, trash) lays out at any name length, as Bitwarden.app does: the
  name is truncated or wrapped, and the two action buttons stay visible at
  the right edge of the header.
- Actual: with a 200-character item name the name text is laid out at full
  width with no clamp, so the header row runs past the right edge of the
  window and the Edit and trash buttons are laid out off screen. Word-level
  OCR of the whole screenshot finds no "Edit" at all; for every normally
  named item in the same position it finds "Edit" at x=2016 px / 1008 pt.
  The header name is drawn right up to the last visible pixel columns (ink
  extends to x=2152 px of 2200 against 2093 px for a normal item), i.e. the
  name overlaps the region the buttons occupy. Cmd-E still opens the editor,
  so the item is not un-editable - but there is no visible button, and
  "Move to trash" is unreachable from the window.
- Repro:
  ```sh
  source qa/harness-gui/env.sh
  python3 -I qa/harness-gui/build_corpus.py long
  zsh qa/harness-gui/run.sh long shots --home $PWD/tmp/gui/state
  # PNG: tmp/gui/runs/long/04-login-item.png (my run: b05-long)
  tesseract tmp/gui/runs/b05-long/04-login-item.png - --psm 3 | grep -c Edit   # 0
  tesseract tmp/gui/runs/b04-note/04-login-item.png - --psm 3 | grep -c Edit   # 1
  ```
  The corpus item is name `"L" + "o"*198 + "ng name"`, a 500-char URL, 40-line
  notes and a 1000-char password, all in the official cipher shape, so the
  app syncs it like any server item.
- Evidence:
  - `qa/logs/gui/evidence/long-name-header.png` - header band of the
    200-char-name item: no Edit, no trash.
  - `qa/logs/gui/evidence/normal-header-edit-visible.png` - same band, normal
    name: "Edit" and the trash icon in their usual place.
  - `qa/logs/gui/evidence/long-name-item-detail.png` - the whole item view.
  - `qa/logs/gui/b05-long.log`; OCR boxes in `tmp/gui/runs/b05-long/analyse.txt`
    (its word list has no "Edit"; normal runs have it at 1008,30).
- Notes: `src/gui/vault_view.zig` builds the header title with
  `cui_text_opts{ .nowrap = true }` and no `.width`, inside a
  `CUI_SIZE_GROW` column next to the button row, so the title takes all the
  width the row can give and the buttons are pushed past the window. The same
  long name is fine in the item list (CUI clips it to "Looo..." with an
  ellipsis), so only the detail header is affected. Not a data-loss bug, but a
  user who opens such an item cannot reach trash or the visible Edit.
