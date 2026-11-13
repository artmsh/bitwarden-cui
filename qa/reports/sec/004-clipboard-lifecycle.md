# Clipboard lifecycle: verification record
- Severity: none (verification record — behaviour matches SECURITY.md except the lock case in 005)
- Area: clipboard
- Expected: a copied secret is marked `org.nspasteboard.ConcealedType`, is cleared after the configured delay only if the pasteboard still holds it, a later copy by another app (or by the app itself) survives the earlier timer, and quit (Cmd-Q path, SIGTERM/SIGINT/SIGHUP) clears a secret whose delay has not passed.
- Actual: all 17 checks pass. The value and the marker are read back by a *second* process from the pasteboard server, so this is not the app's own cache.

## What was run

```sh
SECRETSPEC_REASON="bitwarden-cui QA sec" secretspec run --profile default -- qa/scen/sec/clipboard_lifecycle.sh
# 17 passed, 0 failed, 5 notes
```

`qa/scen/sec/fixtures/clip_test.m` is a small AppKit program linking the real `src/platform/macos.m` (same pattern as `tests/c/quit_clipboard.m`), driven on private named pasteboards (`local.bwcui.qa.<pid>`); the user's clipboard is never touched. Logs: `qa/logs/sec/clipboard/clipboard.log`, per-case traces in `tmp/sec/clip/`.

## Results

| check | result |
|---|---|
| secret copy carries `org.nspasteboard.ConcealedType` and the plain-text value | ok |
| non-secret copy carries no concealed marker | ok |
| 2 s delay: present at t≈1.9 s, gone at t≈3.2 s | ok |
| non-secret copy with a delay is not auto-cleared (app passes 0 for it) | ok |
| another app overwrites the board during the delay: the foreign value survives our timer | ok |
| a second copy (by the app) before the first timer: the first timer does not clear it (change-count check) | ok |
| quit through `-[NSApplication terminate:]` with the delay unexpired: board empty | ok |
| two pending clears, then quit: board empty | ok |
| SIGTERM / SIGINT / SIGHUP: secret present while running, board empty after the signal, process exits | ok (all three) |
| window copy buttons (harness `rw`, private board): the password copy has the concealed marker (`password_concealed=true`), the username/URI/notes copies do not | ok |

## Notes (not defects)

- **`clear after: never` (clipboard_seconds = 0)** leaves the value on the pasteboard indefinitely, also after lock and after quit: there is no pending clear to run. That is what the setting says, but the Settings label ("Clear copied values from the clipboard after") does not warn that "never" also disables the quit-time clear.
- **Lock does not remove the value from the pasteboard** — filed as 005.
- `-[NSApplication terminate:]` is asynchronous; a test helper that returns from `main` immediately after calling it skips the `willTerminate` notification (this bit the first version of `clip_test.m`, not the app: the app's CUI loop keeps running).
