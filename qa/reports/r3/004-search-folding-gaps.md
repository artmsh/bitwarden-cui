# Search case folding misses Latin Extended-B and Greek with dialytika; NFC and NFD do not match
- Severity: minor
- Area: vault list (search)
- Expected (README): "Search ignores case in Latin, Greek, Cyrillic and Armenian".
- Actual, in the real window (`qa/logs/r3/search.log`, shots `qa/shots/r3/s-0..9.png`):
  | Query | Item | Result |
  |---|---|---|
  | `pässw`, `PÄSSW` | Pässwörd ✓ 日本 | match (control) |
  | `șosea` | Șoseaua Ținutului (U+0218) | **no match** (`ȘOSEA` matches) |
  | `ơn trời` | Ơn Trời Việt (U+01A0) | **no match** |
  | `ϊασων`, `ϋ` | ΪΑΣΩΝ Ϋ (U+03AA/U+03AB) | **no match** |
  | `ǆungla` | Ǆungla ǅ (U+01C4/U+01C5) | **no match** |
  | `café` (NFC) | Café Résumé stored as NFD | **no match** (an NFD query matches) |
- Cause: `vault.lowerCp` covers Latin-1, Extended-A and Extended Additional, but not Latin Extended-B (U+0180–U+024F: Romanian Ș/Ț, Vietnamese Ơ/Ư, Pinyin Ǎ, the Ǆ/ǅ/ǆ titlecase triples). Its Greek range stops at U+03A9, so Ϊ (U+03AA) and Ϋ (U+03AB) are left out. Neither the index nor the query is normalized.
- Notes: Romanian and Vietnamese are Latin scripts, so the README claim is not met. Names typed on macOS and synced from file names are often NFD.
