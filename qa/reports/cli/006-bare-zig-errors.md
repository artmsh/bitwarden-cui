# Several CLI failure paths print raw Zig error identifiers instead of a `bwcui:` message
- Severity: polish
- Area: docs
- Expected: a consistent `bwcui: <what failed>: <detail>` line on stderr, exit 1 (as `create failed: ServerError <server message>` does).
- Actual (all exit 1, stderr verbatim):
  - `echo '' | bwcui create` → `error: UnexpectedEndOfInput`
  - `echo 'not json' | bwcui create` → `error: SyntaxError`
  - `echo '{"type":1,"name":"a","name":"b"}' | bwcui create` → `error: DuplicateField`
  - `bwcui totp <id-with-garbage-seed>` → `error: InvalidTotp`
  - `BWCUI_HOME=<a regular file> bwcui sync` → `error: NotDir`
  - state file not writable → `bwcui: sync failed: PermissionDenied ` / `bwcui: login failed: PermissionDenied ` (Zig error tag via `detail()`, with an empty detail after it)
  - unreachable/plain-HTTP server → `bwcui: login failed: Network ` / `bwcui: sync failed: Network ` with no cause (DNS/TLS/refused all look identical; `https://`-less URLs silently become an unreachable API base)
  - `bwcui generate --length 4294967296` → `error: Overflow`
  Also: a corrupt `account.json` (empty, invalid JSON, array, missing fields) is reported only as `bwcui: not logged in` — the user is told they are logged out when the state file is damaged (exit 1, files left in place, no repair hint).
- Size limits surface as bare errors too: a draft > 1 MiB on stdin (`python3 -c 'json.dump({"type":1,"name":"big","notes":"A"*1200000})' | bwcui create`) prints `error: StreamTooLong`, and `bwcui webauthn-url <server>` with 2 MB on stdin does the same (the reader limits are 1 MiB in `src/cli.zig:188` and 1 MiB in `src/cli.zig:137`); neither says what the limit is. Evidence: `qa/logs/cli/b12-faces.log` section F, `qa/logs/cli/b13-callbacks.log` ("webauthn-url 2MB-stdin").
- Repro: `qa/scen/cli/b3-validation.sh`, `qa/scen/cli/b4-crash.sh`, `qa/scen/cli/b6-state.sh`.
- Evidence: `qa/logs/cli/b3-validation.log`, `qa/logs/cli/b4-crash.log`, `qa/logs/cli/b6-state.log` (account-* rows), `qa/logs/cli/b8-followups.log` section B (immutable vault.json/account.json).
- Notes: the CLI is a scripting surface (the suites parse its output) and has no --json error mode; stable, prefixed messages with the failing operation would make failures diagnosable. Not a data-integrity problem.