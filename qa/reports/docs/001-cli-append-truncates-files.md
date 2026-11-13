# CLI stdout truncates a file opened in append mode

- Severity: major
- Area: docs (CLI/tooling)
- Expected: writing CLI output to a file opened with `>>` appends, as every other
  command-line tool does; `bwcui dump >> vault.jsonl` should append one JSON document.
- Actual: the first write truncates the file and subsequent writes seek back to offset 0. With
  `>>` the file ends up holding only the tail of the last write (or its start, with a stale
  tail), never the concatenation. Data already in the file is destroyed.
- Root cause (strongly indicated): `src/cli.zig` writes stdout through
  `std.Io.File.stdout().writer(io, &buf)`. In Zig 0.17.1 that Writer defaults to
  **positional** mode (`std/Io/File/Writer.zig`: `mode: Mode = .positional`, tracks
  `pos`) and falls back to streaming only when the fd is unseekable. A regular file opened
  with O_APPEND is seekable, so the write goes to the writer's tracked offset (0) and overwrites
  instead of appending. `writerStreaming()` would be the fix; that is product code, not
  touched by QA.
- Repro (copy-paste):
  ```
  cd /Users/art/projects/bitwarden-cui
  source tmp/docs/env.sh
  printf 'HEADER-LINE\\n' > /tmp/out.txt
  "$BWCUI" generate --length 10 >> /tmp/out.txt
  "$BWCUI" generate --length 10 >> /tmp/out.txt
  wc -c /tmp/out.txt    # 12 bytes: HEADER-LINE is gone, one password remains
  od -c /tmp/out.txt
  ```
  Control: `echo AAA >> /tmp/out.txt` and `python3 -c 'import os;os.write(1,b"x\\n")' >> f`
  append correctly on this machine, so it is the CLI, not the shell.
- Evidence: `qa/logs/docs/cli-redirect-truncation.txt`. Reproduced with bash and zsh,
  with `generate` and `dump-cached`; pipe capture (`| wc -l`) and single `>` are unaffected.
- Notes: does not touch the vault or leak secrets, but the README advertises the CLI as
  "handy for scripting", and the common script idioms (`>>` into a log or a JSONL vault
  export) silently lose data. Worth fixing before anyone scripts against it.
