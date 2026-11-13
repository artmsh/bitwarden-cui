# Security E2E coverage (task-3)

Scope: security-relevant behaviour of the shipped `bwcui` CLI and `bwcui-harness`
(the GUI code on a hidden window; the visible app window was the Lead's), macOS
27.0.1, 2026-11-11. All scenarios are reproducible; every report below cites its
script and log. Nothing here modifies product code.

## What was covered

| area | script | result | report |
|---|---|---|---|
| TLS/certificate validation: self-signed RSA/ECDSA (TLS 1.3), untrusted CA + valid leaf, expired, not-yet-valid, SAN mismatch, name-constrained intermediate, IP-literal URL, TLS 1.2 RSA, TLS 1.2 ECDSA, client-certificate request, static-RSA cipher; server closes before/during handshake, plain HTTP at an https URL, connection refused, unknown host, redirect on POST, silent server, blackholed connect; login-window text; host matching of `bwp_trust_evaluate` against real trusted chains (case, trailing dot, wildcard, other host, expiry) | `qa/scen/sec/tls_matrix.sh` | **29 passed, 0 failed, 13 notes**; no certificate-validation bypass | 001, 002, 003 |
| clipboard lifecycle: concealed marker on secrets only, timed clear, foreign overwrite not stomped, second copy survives the first timer, quit (`terminate:`) clears, SIGTERM/SIGINT/SIGHUP clear and exit, window copy buttons mark the password concealed | `qa/scen/sec/clipboard_lifecycle.sh` | **17 passed, 0 failed, 5 notes** | 004, 005 |
| lock/quit: SIGTERM/SIGINT/SIGHUP at start-up and unlocked; SIGKILL mid-login and mid-sync; store parse/leftovers/temp files; SIGABRT and core files; store permissions after login/sync/logout; plaintext-secret search; argv/environment of running processes; live vmmap of an unlocked and a locked process; memscan re-run | `qa/scen/sec/lock_quit_memory.sh`, `qa/scen/sec/secrets_exposure.sh` | **18 + 15 passed, 0 failed**, memscan PASS | 007 |
| screen-lock notification locks the vault immediately (posted into a live app) | `qa/scen/sec/lock_quit_memory.sh` (section 2) | pass | 007 |
| 2FA callback fuzz (schemes, missing/duplicate/oversized/percent-encoded parameters, JSON shape, Duo `|` ambiguity) and stub-server error paths, wrong password ×5 | `qa/scen/sec/error_ux_2fa.sh` | **30 passed, 0 failed, 7 notes** | 008, 003 |
| cleartext http:// accepted by the CLI and the password-equivalent hash sent in clear | (Lead's report) | filing by Lead | 006 |

## Findings

| # | title | severity |
|---|---|---|
| 002 | no network timeout: login hangs on a silent or blackholed server | major |
| 005 | lock leaves a copied secret on the system pasteboard | minor |
| 003 | opaque `Network`/`Http`/`BadResponse` errors, empty detail, TLS 1.2+ECDSA indistinguishable from a network fault | minor |
| 008 | `error=` with an empty value prints nothing after "connector reported:" | minor |
| 001 | TLS/certificate validation matrix | verification record, no defect |
| 004 | clipboard lifecycle | verification record, no defect |
| 007 | lock/quit and store hygiene | verification record, no defect |
| 006 | cleartext-http credentials | filed by the Lead |

No secret leak (memory, store, clipboard, argv, environment) and no certificate
bypass was found; the two things that are security-relevant are 006 (filed by the
Lead) and 002/005.

## What was not tested, and why

- **The trusted TLS path end-to-end.** Accepting a locally served certificate
  needs a CA in the login keychain, which needs an interactive password
  (`tests/trust-settings.sh`, run by hand). The trust decision itself was
  exercised with the real `bwp_trust_evaluate` on already-trusted public chains
  (example.com, vault.example) at fixed times, and the rejection path end-to-end
  through real handshakes.
- **Certificate/key mismatch at the server** (a server whose certificate does not
  match its private key): python and openssl both refuse to start such a server,
  so the client's handshake-signature check was not exercised. Coverage gap, not
  a defect.
- **The expiry reason through a real handshake**: with an untrusted root macOS
  reports the root before the leaf expiry. The expiry reason is covered at the
  trust layer with a trusted chain evaluated after expiry.
- **The visible app window** (Lead's area) and the private
  `~/Library/Application Support/BitwardenCUI` (never touched; all runs used
  copies under `tmp/sec/`).
- **`tests/twofactor-e2e.sh` connector legs and `--server`**: the CDP bridge
  timed out (`cdp_connector: Page.enable timeout`) and the Argon2 fixture cannot
  log in non-interactively (WebAuthn). The callbacks those legs produce are
  covered by the fuzz in 008.
- **A true mid-KDF signal**: the Argon2 fixture cannot log in non-interactively;
  a stand-in with an edited KDF made the harness retype its wrong-password
  sentinel and exit first. SIGTERM while unlocking a real account is covered.
- **Sleep / screen-lock notifications via a real display sleep** were simulated
  by posting `com.apple.screenIsLocked` from another process (verified to lock a
  live app); the OS itself was not put to sleep.
- **Paging/swap, WindowServer and pasteboard-server copies, rendered pixels**:
  SECURITY.md lists these as out of scope for `tests/memscan.sh`; unchanged.
- **`/bin/ps` is blocked by the sandbox**, so argv/environment were read with a
  small `sysctl(KERN_PROCARGS2)` helper (`qa/scen/sec/fixtures/procargs.c`).

## Scenario inventory (`qa/scen/sec/`)

`tls_matrix.sh`, `clipboard_lifecycle.sh`, `lock_quit_memory.sh`,
`secrets_exposure.sh`, `error_ux_2fa.sh`; fixtures: `fixtures/certs.py`,
`fixtures/server.py`, `fixtures/trustcheck.py`, `fixtures/clip_test.m`,
`fixtures/notify.m`, `fixtures/notif_watch.m`, `fixtures/procargs.c`,
`fixtures/memscan_inspect.py`.

Logs: `qa/logs/sec/{tls,clipboard,lock,exposure,err}/`.
