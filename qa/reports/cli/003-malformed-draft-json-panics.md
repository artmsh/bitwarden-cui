# Out-of-range integers in a draft JSON panic the CLI (exit 134) instead of a usage error
- Severity: minor
- Area: editor
- Expected: a bad value in the draft (`type`, `fields[].type`, `fields[].linkedId`, `login.uris[].match`) is rejected with a `bwcui: ...` message and exit 1, as the server's own validation is (e.g. `Invalid type`).
- Actual: `draftFromJson` narrows with unchecked `@intCast` (`src/cli.zig:223, 239, 249, 250`); any value that does not fit the destination integer panics in ReleaseSafe. The CLI aborts with a Zig panic trace and exit code 134. An item type of 300, a custom-field type of -1 or 999999, a linkedId of -1 or 2^32 and a URI match of -1, 300 or 2^32 all panic. Positive in-range values are fine (unknown types are rejected by the server with `Invalid type`). The panic prints absolute source paths (minor info disclosure).
- Repro:
  ```sh
  for j in '{"type":300,"name":"x"}' '{"type":-5,"name":"x"}' '{"type":1,"name":"x","fields":[{"name":"a","value":"b","type":-1}]}' '{"type":1,"name":"x","fields":[{"name":"a","value":"b","type":3,"linkedId":4294967296}]}' '{"type":1,"name":"x","login":{"uris":[{"uri":"https://x","match":300}]}}'; do
    echo "$j" | zig-out/bin/bwcui create; echo "rc=$?"
  done
  # each: thread N panic: integer does not fit in destination type ... rc=134
  ```
- Evidence: `qa/logs/cli/b4-crash.log` lines for item-type-300 / item-type-neg / item-type-999999 / field-type-neg / field-type-999999 / field-linked-neg / field-linked-huge / uri-match-neg / uri-match-300 / uri-match-huge.
- Notes: only reachable with malformed input on stdin (the GUI editor feeds constrained values), so this is a robustness/DoS-of-yourself issue, not a security hole. Same code path is used by `bwcui edit`.
