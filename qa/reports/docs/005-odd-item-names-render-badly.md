# Items with a spaces-only or control-character name render as blank or broken rows

- Severity: polish
- Area: vault list / item view
- Expected: a name the UI cannot show meaningfully gets the same treatment as an empty one
  ("(no name)"), and an item name never breaks the list row or the details header layout.
  `vault_view.zig` already substitutes "(no name)" when `plain_name.len == 0`.
- Actual, with names created through the CLI on vault.example (valid on the server):
  1. Name "   " (three spaces): the list row and the details header render **nothing** - the
     row shows only the subtitle (`user-spaces`) and the details header shows only the type
     label "Login". The "(no name)" fallback does not trigger because `len > 0`.
  2. Name `line1\\nline2\\ttab-end`: the list row draws the name on three text lines
     ("line1", "line2 tab-end" plus the subtitle), overflowing the fixed 52 pt row; the
     details header also becomes two lines and pushes the type label down (OCR y: name 39/88,
     type 135 vs 85 for a normal item). A longer multi-line name would collide with the next
     row.
  3. Name of 200 chars: truncated with an ellipsis in the list (good) and runs to the right
     edge of the details header (680 px of text starting at x=1229, the Edit button sits at
     x=1974) - clipped by the column, not overlapped.
  4. A name containing a NUL escape (`"\\u0000x"`) is accepted by the CLI/server and
     renders as an empty name (C string stops at the NUL).
- Repro:
  ```
  cd /Users/art/projects/bitwarden-cui && source tmp/docs/env.sh
  printf '{"type":1,"name":"   ","login":{"username":"user-spaces","password":"p","uris":[]}}' |
    BWCUI_PASSWORD="$DOCS_PASSWORD" "$BWCUI" create
  # then: cp -R "$BWCUI_HOME" tmp/docs/home-copy
  #       BWCUI_HOME=$PWD/tmp/docs/home-copy "$HARNESS" shots tmp/docs/shots-live < tmp/docs/pw.txt
  tmp/docs/ocr tmp/docs/shots-live/02-vault.png | head -12
  ```
- Evidence: OCR of `tmp/docs/shots-live/02-vault.png` (blank row, "line1"/"line2 tab-end"
  as separate lines), `tmp/docs/shots-newline/03-item.png` (two-line header),
  `tmp/docs/shots-long/03-item.png` (200-char header), code `src/gui/vault_view.zig`
  (list row: name/subtitle; details header `nowrap = true`).
- Notes: cosmetic, but a vault can contain such names (an import or another client can write
  them), and a multi-line row shifts every row below it. Suggest trimming/collapsing
  whitespace for display, using "(no name)" when the trimmed name is empty, and forcing
  `nowrap` + a single-line elision in the row.
