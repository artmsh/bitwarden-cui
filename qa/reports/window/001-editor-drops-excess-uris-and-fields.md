# Editor silently drops websites and custom fields beyond its fixed buffers

- **Severity: major** (silent data loss on the server)
- **Area:** editor / item view
- **Found by:** Lead, real window (visible app, synthetic input at the widgets' laid-out positions)

## Expected

Opening an item and pressing **Save** must either keep every website and custom
field the item has, or refuse to save / warn that fields beyond the editor's
capacity will be dropped. The official Bitwarden client keeps them.

## Actual

An item with **18 websites and 26 custom fields** was opened in the editor,
only the *Username* text was changed, and **Save** was clicked. After a sync
the server holds **16 websites and 24 custom fields**:

```
uris before 18 after 16
  lost: ['https://over.example/site/16', 'https://over.example/site/17']
fields before 26 after 24
  lost: ['field 21', 'field 22']
```

No warning is shown, no error, the save reports success (a "Item saved" toast).
The count limits are hard-coded in `src/gui/editor.zig`:

```zig
const max_uris = 16;
const max_custom = 24;
...
// openEdit: silently stop loading what does not fit
for (cph.uris) |u| { if (e.uri_count == max_uris) break; ... }
for (cph.custom) |f| { if (e.custom_count == max_custom) break; ... }
// and the UI offers no "add" once full, no message either
if (e.uri_count < max_uris and ...) ...
if (e.custom_count < max_custom) { ... }
```

Items with more than 16 websites are not exotic: a password can be shared
by many hosts, and migrating users often have items accumulated over years.
The loss is permanent on the server (the PUT replaces the whole item), and a
user has no way to know it happened.

## Repro

```sh
cd /Users/art/projects/bitwarden-cui
python3 qa/bin/mk_overcap.py                      # creates the 18-URI / 26-field item with bw
python3 qa/scen/window/02-editor-overcap.py       # opens it in the real window, edits the
                                                  # username, saves, and diffs against bw
```

Result of the run (qa/logs/window/02-editor-overcap.log):

```
ok   fixture has 18 websites
ok   fixture has 26 custom fields
ok   username change saved
FAIL all 18 websites survive the editor save  [16]
FAIL all 26 custom fields survive the editor save  [24]
```

## Evidence

- `qa/logs/window/02-editor-overcap.json` — the full item from the official
  `bw get item` before and after the save, including which entries were lost.
- `qa/logs/window/02-editor-overcap.log` — the run output.
- `qa/shots/edit-before-save.png`, `qa/shots/after-save.png` — the editor and
  the details pane after the save.
- `qa/shots/rw-02-edit.png` — an earlier run that shows the editor listing the
  websites with no sign of the two it dropped.
- The hidden-window harness reproduces the same truncation on its own corpus:
  `qa/logs/gui/b10-rw-overcap.log` (corpus `overcap-fields`, 26 fields) — after
  the harness rw flow the item has 24 fields.

## Notes

This is one of the few findings that *changes the vault*. The CLI has the same
class of bug in a different place (see `qa/reports/cli/002`: a partial draft
erases fields), so the two together mean any write path can lose data unless
the user is careful.

Suggested direction (not implemented, QA only): raise the buffers to sizes the
server allows, or refuse to open such an item for editing with an explicit
message, or keep the untouched overflow verbatim when serialising the PUT.
