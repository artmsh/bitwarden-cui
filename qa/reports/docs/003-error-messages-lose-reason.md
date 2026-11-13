# Error paths print raw Zig error names, and most hide the real reason

- Severity: minor
- Area: docs (CLI/GUI error messages, robustness)
- Expected: a failed command says what went wrong in words a user can act on, matching the
  good messages the CLI already has ("bwcui: no item X", "bwcui: item has no TOTP", the
  server's own "Username or password is incorrect. Try again").
- Actual: several paths print an internal Zig error name, often with an empty detail:

  | Path | Printed |
  |---|---|
  | `bwcui login`, prelogin returns 429 (rate limited; Vaultwarden body says "Too many requests") | `bwcui: login failed: Http ` |
  | `bwcui login`, connection refused / TLS 1.2 ECDSA server (SECURITY.md L104) | `bwcui: login failed: Network ` |
  | `bwcui dump-cached` with a wrong password | `bwcui: unlock failed: WrongPassword` |
  | `bwcui edit` with a different type in the draft | `bwcui: edit failed: TypeChange ` |
  | `bwcui parse-callback` with a malformed URL | `bwcui: bad callback: BadCallback` |
  | `bwcui totp` with a garbage seed | `error: InvalidTotp` (uncaught, no command context) |
  | `bwcui create` with malformed JSON | `error: SyntaxError` / `error: UnexpectedEndOfInput` |
  | `bwcui generate --length abc` | `error: InvalidCharacter` |
  | `bwcui generate --length -5` | `error: Overflow` |
  | GUI sync failure offline | toast "Sync failed / Failed: Network" |
  | GUI login with TLS 1.2 ECDSA | alert "Login failed / Failed: Network" |

  The root causes are `api.prelogin` returning bare `error.Http` without reading the
  server's message (`src/api.zig`), the CLI's `fail()` printing `{t}` of the error
  (`src/cli.zig`), and `worker.fail`'s catch-all "Failed: {t}" fallback
  (`src/worker.zig`). `errorMessage()` already knows how to read Vaultwarden's
  `message`/`errorModel.message`, but prelogin/login never pass the body to it.
- Repro:
  ```
  cd /Users/art/projects/bitwarden-cui && source tmp/docs/env.sh
  BWCUI_PASSWORD=wrong "$BWCUI" dump-cached                    # WrongPassword
  printf '{"type":1,"name":"x"}' | BWCUI_PASSWORD="$DOCS_PASSWORD" "$BWCUI" edit <id>  # TypeChange
  qa/scen/docs/cli-edge.sh                                     # the whole matrix
  qa/scen/docs/tls-manual.sh                                   # TLS 1.2 ECDSA -> "Network"
  ```
- Evidence: `qa/logs/docs/cli-edge.txt`, `qa/logs/docs/cli-http-errors.txt` (prelogin 429 body
  "Too many requests" vs the CLI's "Http"), `qa/logs/docs/tls.txt` (TLS 1.2 ECDSA -> "Network"
  in the CLI and in the login window), `qa/logs/docs/totp.txt`.
- Notes: no secrets leak. The SECURITY TLS claim is still true (the server cannot be reached),
  but the message says "Network", which points a user at their connectivity instead of at
  the server's cipher configuration. Low-risk, high-value UX fix.
