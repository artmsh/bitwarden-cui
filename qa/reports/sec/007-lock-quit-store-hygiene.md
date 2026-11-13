# Lock/quit behaviour and BWCUI_HOME hygiene: verification record
- Severity: none (verification record — no defect found)
- Area: memory | login | sync
- Expected: quitting or being signalled at any point exits through the app's own path, leaves no temporary/partial files, keeps the store parseable, and no core file with a decrypted vault appears. After lock the process holds no secret. The store directory is 0700 and every file 0600.
- Actual: all 18 checks in `qa/scen/sec/lock_quit_memory.sh` and all 15 in `qa/scen/sec/secrets_exposure.sh` pass.

## What was run

```sh
SECRETSPEC_REASON="bitwarden-cui QA sec" secretspec run --profile default -- qa/scen/sec/lock_quit_memory.sh
# 18 passed, 0 failed, 3 notes
SECRETSPEC_REASON="bitwarden-cui QA sec" secretspec run --profile default -- qa/scen/sec/secrets_exposure.sh
# 15 passed, 0 failed, 2 notes
```

Logs: `qa/logs/sec/lock/`, `qa/logs/sec/exposure/`; snapshots (vmmap/leaks/argv+environment via `sysctl KERN_PROCARGS2`) in `tmp/sec/lock/mem/`.

## Results

| check | result |
|---|---|
| SIGTERM 0.3 s after start (before the window exists) | exits through the quit path in 0.35 s, rc 0 |
| SIGTERM / SIGINT / SIGHUP while unlocked | same, rc 0 in 0.30–0.35 s |
| BWCUI_HOME after each of those | still parses, no `.tmp` files |
| a slow unlock KDF (account copy edited to 20M PBKDF2 iterations) | the harness repeated the wrong-password path and exited before the signal could land; not a useful measurement, see limits |
| SIGKILL mid-login (server that never answers) | only `device.json` (written at start-up) left, valid JSON, no temp files |
| SIGKILL mid-sync (account pointed at a stalled stub) | `account.json`, `device.json`, `vault.json` all still parse, no `.tmp` files, `vault.json` is the previous good sync (atomic write in `src/store.zig` holds) |
| SIGABRT (RLIMIT_CORE=0) | no core file in `/cores`; no crash report with memory contents |
| store permissions | directory 0700 and every file 0600 after login+sync, after a second sync, after logout (a hand-made 0755 directory is tightened on the first write) |
| after logout | only `device.json` remains (by design, SECURITY.md) |
| plaintext secrets in the store | none of the 17 decrypted item passwords/TOTP/notes appears in any file under `BWCUI_HOME`; the master password does not either |
| argv / environment of a running CLI | password never in argv; it is in the CLI's own environment (documented in SECURITY.md for scripts); no password hash in argv |
| argv / environment of a running harness | password on stdin is not in argv or environment |

## Notes and limits

- **Lock is not a pasteboard wipe** — filed as 005.
- **memscan** (`tests/memscan.sh` re-run with the QA home and an organization key) passes: all 8 positive controls found while unlocked, every secret at 0 hits after lock. Live `vmmap -summary` of the same process: physical footprint 47.1 MB unlocked, 47.9 MB after lock — no large mapping of secret material left over. `leaks` output is recorded but a leak of a wiped buffer would not show there, so it proves nothing by itself.
- **The mid-KDF signal case was not measured usefully**: with the edited KDF the harness spends the time retyping its wrong-password sentinel and exits; the Argon2 fixture account cannot log in non-interactively (it needs WebAuthn), so a true mid-KDF kill was not reproduced. What is covered is SIGTERM while unlocking with a real account (the KDF plus sync window) — see the table.
- **The visible app window was not driven** (Lead's area); everything here is the hidden harness and the CLI.
- **No `~/Library/Application Support/BitwardenCUI` access**: all runs use copies under `tmp/sec/`.
