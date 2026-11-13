# Custom fields after the 16th copy and reveal the 16th field's value
- Severity: major
- Area: item view
- Build: bwcui aa91b581d5e6, app 85dede7b24d1 (uncommitted tree on de1cb2c)
- Expected: Copy on field N copies field N's value. The eye on a hidden field N reveals only field N.
- Actual: for every field with index ≥ 15, Copy copies the value of field index 15, and the reveal toggles all of them together.
  On an item with 20 fields (`fld00..fld19`, odd indices hidden): Copy on `fld17` gives `val-15-secret`, and Copy on the plain field `fld18` also gives `val-15-secret`. One eye click on `fld17` shows `fld15`, `fld17` and `fld19`.
- Cause: `src/gui/vault_view.zig`, details(): `customRow(app, ui, v, cph, f, @intCast(@min(i, 15)))`. The clamped index is used for `copy_custom`, the reveal bit `32+i` and the widget id `1000+i`.
- Repro:
  ```sh
  cd /Users/art/projects/bitwarden-cui
  python3 qa/scen/r2/g-window.py setup     # creates r2:many-fields (20 fields) on the QA account
  python3 qa/scen/r2/g-window.py run       # G1 lines
  python3 qa/scen/r2/g-window.py clean
  ```
  By hand: create the item with `bwcui create < item.json` (20 entries in `fields`), open it in the app, scroll to `fld17`, click its copy icon, then run `pbpaste`.
- Evidence: `qa/logs/r2/g-window.log` (G1), `qa/shots/r2/g1-reveal-fld17.png`. Reproduced in 2 of 2 runs.
- Notes: the wrong credential gets pasted, and a hidden secret goes out where the user asked for a plain value. Nothing changes on the server. Since M1 the editor keeps more than 16 fields, so such items are expected. `tests/gui-regress.sh` covers only the editor side.
