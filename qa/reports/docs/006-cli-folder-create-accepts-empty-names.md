# CLI folder-create accepts empty and unbounded folder names (blank sidebar rows)

- Severity: minor
- Area: folders (CLI) / vault sidebar
- Expected: the GUI refuses to create a folder without a name (it trims and requires
  `name.len > 0`, `src/gui/dialogs.zig`). The CLI should be no more permissive, because
  a nameless folder is unclickable in the sidebar: it renders as a blank row under "Folders".
- Actual: `bwcui folder-create ""` exits 0 and creates a folder with a null/empty name
  (server accepts it). `folder-create` also accepted a 10 000-character name, "../../etc/passwd"
  and "a/b" without complaint (those are harmless as names, but nothing bounds the length).
  The resulting sidebar shows an unnamed row between "Folders" and the first named folder
  (OCR of the hidden-window screenshot: "Folders" then a gap, then "spaced").
  Duplicate names are also accepted twice - that one matches Bitwarden, so it is not a defect.
- Repro:
  ```
  cd /Users/art/projects/bitwarden-cui && source tmp/docs/env.sh
  "$BWCUI" folder-create ""; echo "rc=$?"          # rc=0
  BWCUI_PASSWORD="$DOCS_PASSWORD" "$BWCUI" sync     # count goes up by one
  cp -R "$BWCUI_HOME" tmp/docs/home-copy
  BWCUI_HOME=$PWD/tmp/docs/home-copy "$HARNESS" shots tmp/docs/shots-live < tmp/docs/pw.txt
  tmp/docs/ocr tmp/docs/shots-live/02-vault.png | grep -A2 Folders
  ```
- Evidence: `qa/logs/docs/cli-edge.txt` (folder-create rows, all rc=0),
  `qa/logs/docs/store-matrix.txt` (7 folders including the empty one), OCR of
  `tmp/docs/shots-live/02-vault.png`.
- Notes: no data damage; the folder can be renamed/deleted from the GUI. Fix: validate
  `name.len > 0` (trimmed) and a sane maximum in the CLI path, as the GUI does.
