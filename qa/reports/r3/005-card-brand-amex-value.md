# Card brand "American Express" is saved as "American Express"; Bitwarden's value is "Amex"
- Severity: minor
- Area: editor (card)
- Expected: brand values interoperate with other Bitwarden clients. bitwarden/clients `CardDetailsSectionComponent` displays "American Express" but stores `Amex` (checked via DeepWiki). The other brands store their names.
- Actual:
  - A card created by `bw` with `brand: "Amex"` opens in the editor with Brand = **Other** (`qa/shots/r3/c-amex-edit.png`). The value is only rewritten if the select is touched; a name-only save keeps `Amex` (`bw` diff clean).
  - Choosing "American Express" in the select and saving stores `"brand":"American Express"` (`qa/logs/r3/amex-brand.log`). Other clients do not recognise that value, so the brand icon is lost and their own editor shows it as an unknown brand.
- Cause: `editor.zig` `brands` uses display labels as stored values. `indexOf` falls back to "Other".
- Repro: `setup.py` (r3:amex), ⌘E, Brand → American Express, ⌘S, then `bw get item <id> | jq .card.brand`.
