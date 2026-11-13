# CLI panics on an out-of-range item "type"

- Severity: major
- Area: docs (CLI robustness)
- Expected: a malformed draft on stdin (`bwcui create`/`edit` take a `bw`-style item
  JSON) is rejected with an error message and a non-zero exit; other bad types already are.
- Actual: `{"type":-1,"name":"x"}` aborts the process with SIGABRT (exit 134) and a Zig
  panic plus stack trace on stderr:
  ```
  thread 5440043 panic: integer does not fit in destination type
  /Users/art/projects/bitwarden-cui/src/cli.zig:254:5: ... in draftFromJson (bwcui)
  ```
  Same for 256, 65536 and 4294967296. `255` is handled (server rejects with "Invalid type"),
  so the boundary is the `@intCast(u8)` in `draftFromJson` (`src/cli.zig`: kind =
  `@enumFromInt(@as(u8, @intCast(jsonx.int(j, "type") orelse 1)))`).
- Repro:
  ```
  cd /Users/art/projects/bitwarden-cui
  source tmp/docs/env.sh
  printf '{"type":-1,"name":"x"}' | BWCUI_PASSWORD="$DOCS_PASSWORD" "$BWCUI" create ; echo "rc=$?"
  # rc=134, panic trace on stderr
  ```
- Evidence: `qa/logs/docs/cli-json-edge.txt` (bad-type-neg row, plus the `type=-1/256/65536/4294967296`
  probe in the transcript), scenario `qa/scen/docs/cli-json-edge.sh`.
- Notes: no vault data is damaged and no secret leaks (the master password is not in the
  draft), but a crash with a stack trace in a scripting CLI is a robustness defect; it also
  aborts after the account was unlocked, so the "fail with a message" convention of every
  other bad input is broken. `RLIMIT_CORE` 0 meant no core file was left behind
  (SECURITY.md's claim holds even here). Fix: use `std.math.cast` and reject unknown types.
