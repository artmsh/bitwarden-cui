# Lock wipes the app's copy but leaves the secret on the system pasteboard
- Severity: minor
- Area: clipboard
- Expected: SECURITY.md says that on lock "the UI wipes everything it holds: … its copy of the last paste", and that a secret copy is removed after the delay. A user who locks the vault (or walks away and the timeout locks it) reasonably expects the still-pending clipboard secret not to remain readable by every other process — but at minimum the documentation should not imply the pasteboard is cleaned on lock.
- Actual: lock calls `bwp_clipboard_forget()` (`src/gui/app.zig:391`), which only wipes the app's cached copy (`g_paste`); the pasteboard content and its pending clear timer are untouched, so the secret stays on the board until the original delay expires, and another process reads it immediately after lock.

## Repro

```sh
qa/scen/sec/clipboard_lifecycle.sh
# section 6 of qa/logs/sec/clipboard/clipboard.log:
#   note after lock (bwp_clipboard_forget) the copied secret is STILL on the pasteboard; it clears only at the 30 s delay
#   note another process still reads the secret after lock
```

The helper copies a secret with a 30 s delay, then calls exactly the function lock calls (`bwp_clipboard_forget()`) 1 s later:

```
t=2539 value=locked-secret concealed=yes ...     # 1.5 s after the lock call
$ tmp/sec/clip/clip_test read local.bwcui.qa.<pid>
t=0 value=locked-secret concealed=yes ...        # read after the app process exited
```

## Evidence

- `qa/logs/sec/clipboard/clipboard.log` section 6
- `src/platform/macos.m:157-161` (`bwp_clipboard_forget`)
- `src/gui/app.zig:381-392` (`wipeUiSecrets` on lock/logout)
- `src/platform/macos.m:251-255` (`bwp_shutdown`: quit *does* clear the board when a clear is pending)

## Notes

With the default 30 s delay the exposure window is small; with `clear after: never` it is unbounded, and then neither lock nor quit removes it. The fix is the same change-count-guarded clear already used at quit: on lock, if `g_clear_change >= 0` (or unconditionally for a secret copy), run `clear_if_ours`. Whether the delay should be reset or shortened on lock is a product decision; documenting the current behaviour in SECURITY.md is the minimum.
