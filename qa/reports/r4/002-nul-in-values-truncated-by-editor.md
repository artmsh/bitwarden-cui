# Saving an edit truncates every value that holds a NUL character, including fields the user did not change
- Severity: major (silently destroys data on the server; the trigger is rare)
- Area: editor
- Build: 77a2f62, `BitwardenCUI` sha1 e39dc9818bcd
- Expected: a GUI edit that changes only the username leaves the password, notes, websites and custom fields as they were. This is the CLI's behaviour, and `bwcui dump` shows the values intact (`"pre\u0000post"`).
- Actual: the editor's text buffers are C strings (`Text.get()` = `std.mem.sliceTo(buf, 0)`, `src/gui/editor.zig`). Each value is cut at its first NUL when the editor opens, and Save sends the cut values:
  - password `pre\0post` → `pre`. The full value goes to the password history.
  - notes `line1\0hidden-tail` → `line1`.
  - URI `https://a.example\0.evil` → `https://a.example`.
  - text field `v1\0v2` → `v1`.
  The editor shows no warning. The item view also shows the cut value (`https://a.example`).
- Related: when the name starts with NUL (`"\u0000x"`, an item in `qa-docs-a@`), the list shows "x" but the editor's Name field is empty. Save then fails with "The name is required", so the item cannot be edited without renaming it.
- Repro:
  1. `print -r '{"type":1,"name":"r4n nul","login":{"username":"u","password":"pre\u0000post","uris":[{"uri":"https://a.example\u0000.evil"}]},"notes":"line1\u0000hidden-tail","fields":[{"name":"f","value":"v1\u0000v2","type":0}]}' | bwcui create`
  2. In the window: select it, ⌘E, append "2" to Username, ⌘S (`qa/scen/r4/n1_nul.py`).
  3. `bwcui sync; bwcui dump | jq '.[]|select(.name=="r4n nul")'`
- Evidence: `qa/logs/r4/n1-nul.log` shows `{"u":"u2","p":"pre","uris":[{"uri":"https://a.example"}],"notes":"line1","fields":["v1"],"h":[{"password":"pre\u0000post"}]}`. Screenshots: `qa/shots/r4/n1-*.png`, and `b4-esc2s.png` for the nameless editor.
- Notes: the values arrive this way from imports, the API or other clients. The CLI creates them without complaint. Expected fixes: the editor refuses to open such an item, or keeps unchanged fields byte for byte, as it already does for hidden passwords.
