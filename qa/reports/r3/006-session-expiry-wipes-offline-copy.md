# Session revoked elsewhere: sync logs out and deletes the offline copy; save shows a dead-end message
- Severity: minor (improvement)
- Area: sync / session
- Steps: throwaway account `qa-r3-stamp@example.mail`, unlocked in the window. From another client, "Deauthorize sessions" (`python3 -I qa/scen/r3/acct.py stamp …`) or change the master password (`acct.py chpw …`).
- Observed (`qa/logs/r3/stamp.log`, `chpw.log`, shots `st-*.png`, `cp-*.png`):
  - ⌘R sync: the app returns to the login screen with "Login failed / Your session has expired". `account.json` and `vault.json` are deleted, so the offline copy is gone.
  - Save in an open editor: "Could not save / Your session has expired. Log in again." The editor stays, but there is no way to log in again without closing it and losing the draft. A second Save gives the same message.
  - After a master-password change elsewhere, unlock with the new password says only "Invalid master password." The old password unlocks the stale local copy, and the next sync logs out as above.
- Cause: `api.refresh` maps any HTTP 400/401 to `Unauthorized`, then `SessionExpired`, then `App.logout()`, which wipes the account store.
- Notes: the official clients behave in roughly the same way. Suggestions: keep the encrypted cache on an expired session (re-login rather than logout). Offer re-authentication over an open editor. When offline unlock fails while the server is reachable, say the password may have changed elsewhere. The 400 mapping also means that any proxy answering 400 on `/identity/connect/token` deletes the offline copy.
