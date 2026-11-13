# TOTP countdown ring assumes a 30 s period

- Severity: minor
- Area: item view (TOTP)
- Expected: the ring around the TOTP code shows the fraction of the code's period that is
  left, whatever `period` the item's `otpauth://` URI asks for (1..N).
- Actual: the number in the middle is correct (it comes from `totp.remaining()` with the
  real period), but the arc is computed against a hard-coded 30 s in two places:
  `vault_view.zig` calls `countdown(ui, left, 30)` (line 772) and `paintCountdown`
  computes `frac = min(left, period) / period` with that 30. For a 60 s period the ring is
  full for the whole first 30 s and then drains at double speed; a 90 s or 120 s period is
  worse.
- Measured (hidden-window screenshot of an item whose seed is
  `otpauth://totp/ACME:bob?secret=JBSWY3DPEHPK3PXP&period=60&digits=6`, taken when the
  displayed number was **18**):
  - drawn arc: 216 deg of 360 = **0.60** of the circle;
  - correct fraction at 18 s left of a 60 s period: **0.30** (a 2x error);
  - expected for a 30 s period: 0.60 - so the bug is invisible on default seeds.
  Method: decode the PNG (`qa/scen/docs/ring-fraction.py`) and sample the 26 px-radius ring
  around the countdown; the on-colour (CUI control colour 5,98,239) covers 108 of 180 samples.
- Repro:
  ```
  cd /Users/art/projects/bitwarden-cui && source tmp/docs/env.sh
  # (account qa-docs-a has an item "TOTP period60"; screenshots already captured)
  tmp/docs/ocr tmp/docs/shots-totp/04-login-item.png      # shows "Verification code (TOTP) 651 164", ring 18
  python3 qa/scen/docs/ring-fraction.py tmp/docs/shots-totp/04-login-item.png 2029 616 26
  ```
  Re-capture with `qa/scen/docs/shot-edge.sh totp`.
- Evidence: `tmp/docs/shots-totp/04-login-item.png`, `qa/scen/docs/ring-fraction.py`,
  code at `src/gui/vault_view.zig` (totpRow/countdown/paintCountdown).
- Notes: cosmetic; the code itself and "copy" are correct. Fix: pass `p.period` through
  `totpCode`'s `left` out-param (e.g. return it) and use it in `countdown`.
