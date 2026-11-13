# `shots` runs are not reproducible: the vault locked itself mid-run in 2 of ~45 runs, and the harness still exits 0

- Severity: minor (test-harness reliability; may not be a product defect at all - see Notes)
- Area: vault list / unlock (harness)
- Expected: for one fixed account state, `bwcui-harness shots <dir>` writes the
  same ten screens every time, and when it cannot it says so (non-zero exit)
  rather than writing a lock screen where the editor/generator/settings
  should be.
- Actual: in 2 of the ~45 `shots` runs I made against *identical* prepared
  `BWCUI_HOME` copies, the vault was open at `03-item.png` and had dropped to
  the lock screen by `04-login-item.png`; shots 04..08 are then all the lock
  screen. The harness prints no error and exits 0, so the run looks complete
  and its screenshots are silently wrong for every screen after 03.
  The two occurrences were ~27 minutes apart (t2 at 13:25, b07-overcap at
  13:52); runs immediately before and after each one were fine
  (t1, t3, t4, b02..b06).
- Repro:
  ```sh
  source qa/harness-gui/env.sh
  BWCUI_HOME=$PWD/tmp/gui/state BWCUI_PASSWORD="$GUI_PASSWORD" \
    zig-out/bin/bwcui login "$BWCUI_TEST_SERVER" "$GUI_EMAIL"
  for i in 1 2 3 4 5; do
    zsh qa/harness-gui/run.sh lock-$i shots --home $PWD/tmp/gui/state
    tesseract tmp/gui/runs/lock-$i/04-login-item.png - --psm 3 | head -2
  done
  ```
  Observed rate: 1 in 4 (t2 failed, t1/t3/t4 fine), plus one earlier run.
- Evidence:
  - `qa/logs/gui/evidence/spurious-lock-midrun-1.png` - t2's
    `04-login-item.png`: the lock screen (where the item view belongs).
  - `qa/logs/gui/evidence/spurious-lock-midrun-2.png` - t2's
    `06-editor-new.png`: also the lock screen, no editor.
  - `qa/logs/gui/evidence/rerun-ok-1.png` - t3's `04-login-item.png` from the
    same state minutes later: the item view, as expected.
  - `qa/logs/gui/t2.log` and `qa/logs/gui/b07-overcap.log` - both end with
    `--- harness exit 0` and ten "shot" lines.
  - `tmp/gui/runs/t2/ocr.txt` vs `tmp/gui/runs/t3/ocr.txt`; the screenshots'
    mtimes differ by ~27 min for the two failures.
- Notes: I could **not** determine which of two causes it is, because
  `log show` is unavailable in this sandbox ("log: Cannot run while
  sandboxed"):
  1. **Correct behaviour, unreliable test.** `App.handleSystemEvents` locks
     the vault on any `NSWorkspaceWillSleep` / `com.apple.screenIsLocked` /
     `NSWorkspaceSessionDidResignActive` notification when `lock_on_sleep` is
     on (default). The Mac's screen saver/lock firing twice during a 2-hour
     unattended QA session would lock the vault exactly once each time, in
     whichever run was in flight - which fits the timing and the fact that
     neighbouring runs were fine. If so the app is right and only the harness
     run is unreliable.
  2. **Spurious lock.** A notification fires without the screen actually
     locking, or the event bit is stale/misread; then a running app would
     wipe an open editor and the decrypted vault under the user.
  To tell them apart, a debug print in `handleSystemEvents` of `ev` (or a
  harness mode that logs it) is needed; I did not modify src/.
  Either way the harness should fail loudly: after `shots` finishes it can
  assert it ended on the expected screen (`app.screen == .locked` for 09) and
  exit non-zero otherwise, so a locked-mid-run can never be mistaken for a
  clean capture. That, plus the same check in `tests/gui-e2e.sh`, would make
  the suite trustworthy.
