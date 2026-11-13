# Editing an item another client deleted: raw server text; a trashed item stays open in an empty list
- Severity: polish
- Area: editor / vault list
- Purged elsewhere while the editor is open, then Save: "Could not save / Cipher doesn't exist". This is Vaultwarden's raw text. There is no "Discard and reload" and no hint that the item is gone (`qa/shots/r3/cc2-victim-trash-gui.png`).
- Trashed elsewhere, then Save: correctly refused as a conflict, and "Discard and reload" appears (`cc3-trash.png`). After reload, the trashed item stays open with a Restore button under All items, while the list says "No matching items / 0 items" (`cc3-reload.png`). The README says an item must not stay open in a view that leaves it out.
- Repro: `qa/logs/r3/concurrent-gui.log` (create with `bwcui`, open ⌘E in the window, `bw delete item <id> [--permanent]`, ⌘S).
