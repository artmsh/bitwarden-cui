# Master-password re-prompt does not protect notes (secure note content shown and copied freely)
- Severity: major
- Area: item view / security
- Expected: on an item with "Master password re-prompt", every secret needs the master password first. For a secure note, the notes are the secret. In bitwarden/clients the web vault asks before opening any re-prompt cipher's view, secure notes included (`cipher.reprompt !== 0` → `showPasswordPrompt()`; checked via DeepWiki). Here the TOTP and the typed secret fields are gated, but notes are not.
- Actual: selecting a re-prompt secure note shows its whole text in the Notes card. The Notes copy button puts it on the pasteboard (concealed), with no prompt. A re-prompt login also shows its notes in clear.
- Repro:
  1. `source qa/scen/r3/lib.sh; python3 qa/scen/r3/setup.py` creates `r3:note-reprompt` (type 2, reprompt 1, notes `SECRET-NOTE-1 do not show`) and `r3:login-reprompt` (notes `SECRET-NOTE-2`).
  2. Open the app on that account and select `r3:note-reprompt`. The notes are visible. Click the copy icon in the Notes card.
- Evidence: `qa/shots/r3/a-note-reprompt.png` (the header lock icon shows re-prompt is on, and the notes are in clear); `qa/shots/r3/a-login-reprompt.png`. The pasteboard after the copy click: `{'concealed': True, 'string': 'SECRET-NOTE-1 do not show'}`, and no "Confirm your master password" text on screen.
- Cause: `src/gui/vault_view.zig` details() renders `notes` unconditionally and calls `app.copySecret(notes, "Notes")` directly, not through `requestSecret`. TOTP and the typed fields are gated; notes are not.
- Notes: this is a secret leak on the item type most often used for recovery codes and keys. The same pattern as R2-02.
