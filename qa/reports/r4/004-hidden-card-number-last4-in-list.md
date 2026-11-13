# The hide-passwords card shows the last four digits of its number in the list subtitle
- Severity: improvement (needs a policy decision)
- Area: vault list (org permissions)
- Observation: in `r4m:card-hide` (collection "Hide passwords"), the item view masks the number and offers no copy or reveal. The editor shows "Hidden by your organization". The CLI dump has `card.number: null`. The list subtitle still reads "Visa, *1111", decrypted from the hidden number.
- Evidence: `qa/logs/r4/m2-card.log`, `qa/shots/r4/m2-card.png`.
- Notes: the official clients also show the last four digits. Report this only if the CLI dump and the GUI should agree. ⌘P, ⌘T and ⌘U on the card copy nothing (correct).
