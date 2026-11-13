# Touch ID button with a removed enrollment says the fingerprints or keys changed
- Severity: polish
- Area: unlock
- Expected: if `touchid.json` is gone while the lock screen shows "Unlock with Touch ID", the message says Touch ID unlock is no longer set up. That happens after another instance turned it off, after `bwcui logout`, or after a manual cleanup.
- Actual: `failTouchId` maps `error.NotEnrolled` to the same text as `TouchIdInvalid`: "Touch ID unlock was turned off: its key no longer opens this vault (the fingerprints or the account's keys changed)…". Neither cause applies here.
- Repro: forge an enrollment (`qa/scen/r4/touchid_forge.py`), launch, ⌘L, `rm touchid.json`, click the button (`qa/scen/r4/t3_gone.py`).
- Evidence: `qa/logs/r4/t3-gone.log`
- Notes: also, the button is offered from a flag computed at launch or unlock, not from the file at click time.
