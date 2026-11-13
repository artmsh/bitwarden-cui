# "Hide passwords" collection permission bypassed through the item editor
- Severity: major
- Area: editor / security / organizations
- Expected: for a member whose collection access has `hidePasswords: true` (`viewPassword: false` in sync), the password and TOTP seed stay hidden everywhere. The detail view honours `viewPassword` (password, hidden fields and history are masked, with no eye or copy), so the editor should not offer what the view refuses.
- Actual: the detail view correctly hides the password, hidden custom fields and history values. But Edit (⌘E) opens a form whose Password field has a working eye toggle, and ⌘A ⌘C in that field copies it. The TOTP seed field is revealable too. The strength meter also rates the hidden password ("Good").
- Repro:
  1. `python3 -I qa/scen/r3/org.py setup` creates collections `r3-ro` (read only) and `r3-hide` (hide passwords) in the QA org, then invites and confirms `qa-r3-stamp@example.mail` (throwaway member) with those rights.
  2. As the owner: `bwcui create` `r3:hide-item` in `r3-hide` with password `HIDE-PW-SECRET` and TOTP.
  3. Log the member in (`BWCUI_HOME=tmp/qa3/stamp-home`, its password from the QA environment) and open the window. Select `r3:hide-item`, press ⌘E, click the eye in Password.
- Evidence: `qa/logs/r3/org-perms.log` (`revealed in editor: True`, `cmd+c from password field: HIDE-PW-SECRET`, `totp seed revealed: True`); `qa/shots/r3/m-hide-edit.png`, `m-hide-reveal.png`, `m-hide-totp.png`. Sync shows `"edit":true,"viewPassword":false` for that cipher (`tmp/qa3/stamp-home/vault.json`).
- Cause: `editor.fill()` decrypts every field into editable buffers and never looks at `cph.view_password`.
- Control (works): the read-only collection item has no Edit button, ⌘E does nothing, and CLI `edit`/`delete` are refused by the server.
- Notes: an org admin's "hide passwords" setting is defeated by one click. The value is a client-side courtesy either way, since the member has the key, and this client already enforces it in the detail view, but not in the editor. Upstream editor behaviour was not verified.
