# Escape does not close the item editor, and ⌘W discards an unsaved draft without asking

- **Severity: minor** (UX; can lose a draft)
- **Area:** editor / dialogs
- **Found by:** Lead, visible window

## Expected

In Bitwarden.app and in most macOS apps, Escape closes a modal editor that has
no unsaved changes, and ⌘W with unsaved edits either asks or refuses. Here:

## Actual

1. **Escape does nothing** in the item editor (`⌘N` new login, or Edit on an
   existing item): the dialog stays open across repeated Escape presses. Only
   the Cancel button (or Save) closes it. The confirm dialogs ("Move to trash?")
   behave the same way.
2. **A click outside the dialog does nothing either**, so the only way out is
   finding the Cancel button in the footer - which, in an editor taller than the
   window, is the one control that stays pinned.
3. **⌘W (and ⌘Q) quit the app immediately, silently discarding the draft.** The
   app has a single window, so closing it exits; an editor with a typed-in new
   login is dropped without a confirmation. The same is true for ⌘Q. Nothing is
   written, so this is not data corruption, but a user who typed a long note and
   hit ⌘W loses it without warning.

The dialogs are opened with `persistent = true` (`src/gui/editor.zig`,
`x.dialog(..., .{ .persistent = true })`), which is what suppresses the
Escape/backdrop dismissal; the quit path has no "unsaved changes" guard in
`src/platform/macos.m` (`willTerminate` only runs `bwp_shutdown`).

## Repro

```sh
cd /Users/art/projects/bitwarden-cui
python3 qa/scen/window/01-read.py          # leaves the app unlocked
# then, by hand or with qa/bin/app.py:
#   ⌘N, type a name, press Esc  -> dialog stays
#   ⌘N, type a name, ⌘W         -> the app exits and the draft is gone
```

## Evidence

- `qa/logs/window/03-editor-esc.json` — `{"editor_stays_open_on_esc": true}`
  after three Escape presses with a typed draft in the editor.
- `qa/shots/e2-esc-before.png` — the editor holding the typed name.
- `qa/logs/window/03-reprompt-trash.log` — the same check in the automated run.
- Verified for ⌘W: with a typed draft in the open editor, the app's window and
  process are gone 3 s later and `pgrep` finds no `BitwardenCUI` — no prompt.
- `src/gui/editor.zig` — `persistent = true`.

## Notes

Suggestions (not implemented): handle Escape in `dialog`/`App.frame` to call
`closeEditor()` when nothing was typed, and add a "You have unsaved changes"
confirmation to the terminate path when `app.editor != null`.