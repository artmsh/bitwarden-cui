# ⌘P and ⌘T copy a password and TOTP code the organization hides from the member
- Severity: major
- Area: item view / clipboard (org permissions)
- Build: 77a2f62, `BitwardenCUI` sha1 e39dc9818bcd
- Expected: for an item whose collection has "Hide passwords" (`viewPassword: false`), the password and TOTP cannot be shown or copied, as the item view's own masking implies and as `bwcui totp` (refuses) and `bwcui dump` (null) already enforce since a48f697.
- Actual: the item view masks the password and offers no copy button for it, but the keyboard shortcuts of the official app copy it anyway:
  - ⌘P puts the hidden password on the pasteboard (`M-SECRET-PW-2`, toast "Password copied");
  - ⌘T copies the TOTP code; the item view also shows the live code and a copy button next to it, while the CLI refuses `totp` for the same item.
  `src/gui/vault_view.zig` `shortcuts()` → `requestSecret(.copy = .password)` / `.copy_totp` → `copyField` / `copyTotp`: neither checks `cph.view_password` (only `copyHistory` does).
- Repro (real window, keyboard only):
  1. As owner (`bw`), create a login with password+TOTP in a collection the member sees with Hide passwords: `qa/scen/r4/member_setup.sh` (item `r4m:hide`).
  2. `bwcui login` the member into `tmp/qa4/member-home`; `qa/scen/r4/m1_hidden_copy.py` (unlock, select) then `qa/scen/r4/m1b_copy.py`.
  3. Read the pasteboard after ⌘P / ⌘T.
- Evidence: `qa/logs/r4/m1-hidden-copy.log`; `qa/shots/r4/m1b-password.png` (masked password, "Password copied" toast, TOTP shown); CLI contrast `qa/logs/r4/member-cli-dump.log`.
- Notes: leaks exactly the secret the org admin chose to hide; one keystroke, no re-prompt. hide+ro (one collection without hiding) correctly shows everything.
