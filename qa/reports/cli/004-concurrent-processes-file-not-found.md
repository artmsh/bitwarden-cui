# Two `bwcui` processes on one BWCUI_HOME make each other fail (`sync failed: FileNotFound`) and can persist a mixed `vault.json`
- Severity: major
- Area: sync
- Expected: with the GUI open and the CLI used on the same account (the documented setup: both read `BWCUI_HOME`), concurrent runs either serialise or fail loudly-but-safely; at worst a command fails without side effects.
- Actual: `Store.write` uses one fixed temp name per target file (`src/store.zig:51-56`: `.{s}.tmp` → `rename`). Two processes writing `vault.json` at the same time use `.vault.json.tmp`; the loser's `rename` fails with `FileNotFound` and the whole command aborts. Measured: 10 of 25 attempts of two concurrent `bwcui sync` runs failed with `bwcui: sync failed: FileNotFound`; in the 10-way stress, 7 of 50 runs failed. Worse, `create`/`edit`/`delete`/`folder-create` all sync at the end, so a successful server mutation can be reported as a failure (`folder-create` logged `sync failed: FileNotFound` while the folder was created on the server) and the local cache is left stale.
  Data risk: the two writers truncate/write/rename the same temp path. When the two sync bodies differ in length (different account, or the vault changed between the GETs), the surviving file can be a mix of both payloads — a corrupt `vault.json` — because each `writeFile` starts at offset 0 but the longer later write can leave the tail of the earlier one. (Not reproduced in the 50-run window; the mechanism is in the source and worth fixing with a per-process temp name.)
- Repro:
  ```sh
  source tmp/cli/env.sh
  H=tmp/cli/work/conc; zig-out/bin/bwcui login "$BWCUI_TEST_SERVER" "$QA_EMAIL"   # BWCUI_HOME=$H
  for i in $(seq 1 25); do
    (BWCUI_HOME=$H zig-out/bin/bwcui sync >/dev/null 2>>/tmp/a.err) &
    (BWCUI_HOME=$H zig-out/bin/bwcui sync >/dev/null 2>>/tmp/b.err) &
    wait
  done
  cat /tmp/a.err /tmp/b.err | sort | uniq -c   # bwcui: sync failed: FileNotFound
  ```
- Evidence: `qa/logs/cli/b10-evidence.log` section D ("concurrent sync failures: 10/25", vault.json parses: yes), `qa/logs/cli/b7-concurrency.log` sections A/B ("7/50" failed 10-way; `folder-create` reported `sync failed: FileNotFound`), and `qa/scen/cli/b7-concurrency.sh`.
- Notes: also reproduced as two concurrent edits of one item (one update silently lost, last-writer-wins, no conflict warning) — file/edit locking is entirely absent; the temp-name collision is the part that turns a benign race into a spurious command failure.
