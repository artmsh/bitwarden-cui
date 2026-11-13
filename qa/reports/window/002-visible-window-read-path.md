# Visible window: the whole read path, verified against the official CLI

- **Severity: none (verification record — no defect found)**
- **Area:** item view `/` clipboard `/` login `/` vault list
- **Method:** the shipped `zig-out/BitwardenCUI.app` driven on the real display
  (screen capture + OCR for geometry, `CGEventPostToPid`/HID events for input),
  with the official `bw` CLI as oracle.

This is the stream that the hidden-window harness cannot reach: the visible
window, real first-click activation, the real system pasteboard, and the real
render loop at the real window size.

## What was verified (all pass)

| Check | Result |
|---|---|
| Login form: server segment switch (bitwarden.com / bitwarden.eu / Self-hosted), URL field, email, password, submit | works; validation messages are the documented ones ("Enter the server address, starting with https://", "Enter your email address.") |
| Unlock with the right master password | unlocks; wrong password shows "Unlock failed / Enter your master password." |
| Item list: search by name, select item, details render | works |
| Copy username / password / TOTP / both websites / notes / a text custom field / a hidden custom field through the details pane's own copy buttons | every value equals `bw get item` |
| Password copy is marked `org.nspasteboard.ConcealedType` | yes; non-secret copies are not marked |
| TOTP code copied from the window equals RFC 6238 computed at the click time | yes (6 digits, fresh code each period) |
| Multi-line notes copy verbatim (newlines preserved) | yes (24 bytes: `main account\nsecond line`) |
| Copy auto-clears | measured 30.5 s after the copy with the default 30 s setting |
| Lock (`⌘L`) | the app returns to the lock screen; see `qa/reports/sec/005` for what the pasteboard does |
| Re-prompt protected item ("Bank (reprompt)"): Edit asks for the master password first, a wrong password is refused, the right one opens the editor | works |
| Move an item to the trash through the window's confirm dialog; the server has it in the trash afterwards | works (`bw list items --trash` finds it) |
| Delete confirmation text | "Move to trash? / You can restore it from the trash." |
| Window resize | honours the 860x520 minimum; the layout holds at the minimum size (list, details and sidebar all readable, no clipping found by OCR box-overlap analysis) |
| Theme switch in Settings (System / Light / Dark) | writes `theme` 0/1/2 to `settings.json` and repaints immediately |

## Repro

```sh
cd /Users/art/projects/bitwarden-cui
python3 qa/scen/window/01-read.py     # read path, oracle-diffed; 9 checks, 0 fail
python3 qa/scen/window/03-reprompt-trash.py
```

## Evidence

- `qa/logs/window/01-read.log` — 9 passed, 0 failed; `qa/logs/window/01-read.json`
  records, per field, the click point and the value that came out of the pasteboard.
- `qa/logs/window/03-reprompt-trash.log` — re-prompt and dialog checks.
- `qa/logs/window/02-editor-overcap.log` — the editor-overflow finding
  (`qa/reports/window/001`).
- Screenshots: `qa/shots/` (`detail-full.png`, `edit-before-save.png`,
  `after-save.png`, `min-size.png`, `thm.png` dark theme, …).

## Notes for whoever repeats this

CUI receives text only through `insertText:`, so synthetic Unicode-string key
events are ignored; hardware keycodes work. Mouse events never reach the view
through `CGEventPostToPid` (only key events do), so a click must go through the
HID tap and the app must be frontmost. A helper for both is in `qa/bin/`
(`pidtool`, `gclick`, `app.py`).
