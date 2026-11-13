# Password-history Copy bypasses the master-password re-prompt
- Severity: major
- Area: item view / security
- Build: bwcui aa91b581d5e6, app 85dede7b24d1 (uncommitted tree on de1cb2c)
- Expected: on an item with re-prompt on, every secret action asks for the master password first. Show passwords in the history accordion already does.
- Actual: expanding "Password history (n)" and clicking an entry's copy icon puts the old password on the pasteboard (concealed type) with no prompt. Control on the same item: Copy on the current password opens "Confirm your master password".
- Cause: `src/gui/vault_view.zig`, history accordion: `if (x.iconButton(ui, CUI_ICON_COPY, "Copy", .{})) { if (decrypt(...)) |p| app.copySecret(p, "Password"); }`. It calls the copy directly instead of `requestSecret(app, cph, ...)`, and it does not check `cph.view_password`. From reading the code, not run: an organization collection with "hide passwords" is bypassed the same way.
- Repro:
  ```sh
  cd /Users/art/projects/bitwarden-cui
  python3 qa/scen/r2/g-window.py setup     # r2:reprompt-hist: reprompt=1, history entry rp-OLD-pw-1
  python3 qa/scen/r2/g-window.py run       # G2 line
  python3 qa/scen/r2/g-window.py clean
  ```
  By hand: select the item, expand Password history, click the copy icon on the entry, then run `pbpaste`.
- Evidence: `qa/logs/r2/g-window.log` (`G2 history copy -> 'rp-OLD-pw-1' (re-prompt asked: False)`), `qa/shots/r2/g2-history-open.png`, `qa/shots/r2/g2-history-copied.png`. Reproduced in 2 of 2 runs.
- Notes: leaks a secret past a protection the README advertises. Old passwords are often still valid on other sites.
