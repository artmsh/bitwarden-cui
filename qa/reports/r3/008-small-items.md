# Small findings
- **Identity linked fields show "Linked to a field"** (polish, item view). Linked ids 400–418 (identity) are not mapped, while login (100/101) and card (300–305) are. Evidence: `qa/logs/r3/identity-linked.log` (`linked-first` → `Linked to a field`).
- **`bwcui generate` still creates the data folder and writes `device.json`** (polish, CLI; the remainder of R2-16). `env BWCUI_HOME=$(mktemp -d) bwcui generate` leaves `device.json` there. Evidence: `qa/logs/r3/c-cli.log`.
- **Deadline message for very small values** (polish): `BWCUI_HTTP_DEADLINE_MS=1 bwcui sync` says "still answering after 0.0 seconds".
- **Times are shown in UTC** (improvement, item view). "Updated / Created / Password updated" use `YYYY-MM-DD HH:MM UTC`; Bitwarden clients use local time.
- **No background sync** (improvement). The vault syncs only at unlock and on ⌘R / "Sync now". Changes made by other clients do not appear until then; a stale editor is caught only at save time (by the conflict check).
- **Server-side permission errors are raw text** (polish, CLI). A member editing a read-only item gets "edit failed: Cipher is not write accessible" and "Cipher can't be deleted by user". The client already knows `edit:false` from sync and could refuse with its own sentence.
