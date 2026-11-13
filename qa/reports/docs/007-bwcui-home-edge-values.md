# Edge values of BWCUI_HOME / HOME fail with a bare error name

- Severity: polish
- Area: startup / docs (environment)
- Expected: an unusable state directory produces a sentence that says what to fix;
  `BWCUI_HOME=""` behaves like unset (fall back to the default location), as an empty
  variable is how shells export "no override".
- Actual:
  - `BWCUI_HOME=""` is treated as the path "" and the process dies with
    `error: BadPathName` before printing any command's usage. Truly unset works: the default
    `$HOME/Library/Application Support/BitwardenCUI` is created 0700 with a 0600 device.json.
  - `HOME` set to a non-existent directory that it may not create, or empty/unset, gives
    `error: PermissionDenied` (or `BadPathName`) with no mention of the path.
  - `BWCUI_HOME` pointing at a regular file gives `error: NotDir`.
  These are uncaught errors from `Store.open` in both `bwcui` and the app (`main.zig` /
  `cli.zig` both `try` it), so the message is the Zig error name plus a stack trace in
  Debug builds.
- Repro:
  ```
  cd /Users/art/projects/bitwarden-cui && source tmp/docs/env.sh
  BWCUI_HOME= "$BWCUI" generate                       # error: BadPathName
  printf x > /tmp/notadir; BWCUI_HOME=/tmp/notadir "$BWCUI" generate   # error: NotDir
  env -u BWCUI_HOME HOME=/nonexistent-xyz "$BWCUI" generate            # error: PermissionDenied
  env -u BWCUI_HOME HOME=$PWD/tmp/docs/fakehome "$BWCUI" generate      # works, dir 0700
  ```
- Evidence: `qa/logs/docs/store-matrix.txt` (missing/regular-file/read-only rows) and the
  BWCUI_HOME matrix in this finding's transcript; `qa/logs/docs/permissions.txt` for the
  working default path.
- Notes: does not touch the real Application Support directory (all runs redirected
  `BWCUI_HOME`/`HOME` under tmp/docs). Fix: treat "" as unset and wrap `Store.open`
  errors in "cannot use the data directory <path>: <reason>".
