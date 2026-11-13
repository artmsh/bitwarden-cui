# Two-step login and error UX: negative paths (verification record)
- Severity: minor (one wording issue, see "Notes")
- Area: 2fa | login
- Expected: hostile or malformed `bitwarden://` callbacks are refused without a crash; a valid callback survives percent-encoding; the `|` that the server splits the Duo token on can appear exactly once; server errors and bad responses produce a comprehensible message.
- Actual: the parser is strict and safe (30 checks pass, including a 100 KB `data` value); the only problem is that HTTP-level failures print raw Zig error names with an empty detail, already filed as 003.

## What was run

```sh
SECRETSPEC_REASON="bitwarden-cui QA sec" secretspec run --profile default -- qa/scen/sec/error_ux_2fa.sh
# 30 passed, 0 failed, 7 notes
```

Logs: `qa/logs/sec/err/error-ux-2fa.log`.

## parse-callback (sections A of the log)

Accepted, as they must be: a WebAuthn assertion through `data=`, the connector's `error=` (it is checked first and always wins), the first of duplicated parameters, Duo `code`+`state` in either order and with `+`/percent-encoding preserved (`abc+def|st8`, `a%7Cb|s` for a double-encoded pipe).

Refused, without a crash:

| input | result |
|---|---|
| missing / empty `data` | `bad callback: BadCallback` |
| `data` not JSON, `{}`, an object without `response`/`id` | BadCallback |
| bad percent escapes `%ZZ`, trailing `%`, `%00`, `%0A` | BadCallback |
| `https://evil.example/webauthn-callback…`, `bitwarden://evil-callback…`, `bitwardenx://…` | BadCallback |
| 100 KB `data` value | BadCallback, exit 1 |
| Duo missing `code` or `state`, empty either, `|` (literal or `%7C`) inside either, `BITWARDEN://` with a pipe | BadCallback |
| 1 MiB value | the OS refuses the argv (exit 127 "argument list too long") before the app runs |

The `|` rule is enforced exactly as `src/twofactor.zig:145-147` documents: the token is `"{code}|{state}"` and the server splits on the first pipe.

## Stub server (section B)

| stub answer to the prelogin POST | CLI output (exit 1) |
|---|---|
| 500, JSON body | `login failed: Http ` (trailing space, no message) |
| 500, HTML body | `login failed: Http ` |
| 200, invalid JSON | `login failed: BadResponse ` |
| 302 redirect | `login failed: Http ` (the redirect is not followed for a POST, correctly) |
| accept then close | `login failed: Network ` |

All four text failures are bare Zig error names with a trailing space and no detail: filed as 003. The HTML 500 case is notable: the HTML body is not mistaken for JSON and the client does not print it, so no cross-origin data leaks into the UI.

## Wrong master password (section C)

Five attempts against the real server: every one exits 1 with `Username or password is incorrect. Try again`; the server keeps answering the same way (no client-side lockout, no crash, no delay loop). The only file written to a fresh `BWCUI_HOME` by failed logins is `device.json`.

## Not exercised

- `tests/twofactor-e2e.sh` connector legs and `--server`: the connector legs need the headless-Chrome CDP bridge, which timed out in this session (`cdp_connector: Page.enable timeout`), and the server legs need the Argon2 fixture account, whose login cannot be driven non-interactively here (WebAuthn). The project's baseline lists both as green on 2026-11-11; the callbacks they produce are covered by the fuzz above.
- The login *window's* text for these failures: only the CLI was driven here (the window needs a trusted https server for anything past the URL check, see 001).
- Duo's own tenant flow (needs a Duo account) and a real security key.

## Notes

- Wording issue, minor: `error=` with an empty value prints `bwcui: connector reported:` followed by nothing — an empty error string reaches the user. A generic "the browser session was cancelled" would be clearer.
- `tests/twofactor-e2e.sh` was started but could not complete here (CDP timeout); that is an environment limit, not a product failure.
