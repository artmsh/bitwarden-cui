# The CLI accepts a plain-http server and sends the login hash in the clear

- **Severity: major** (security; credentials on the wire)
- **Area:** CLI / transport (`src/api.zig`, `src/cli.zig`)
- **Found by:** sec-e2e (observation), Lead (reproduced and reduced to a script)

## Expected

The GUI refuses a server address that does not start with `https://`
("Enter the server address, starting with https://", `src/gui/auth.zig`).
The CLI should apply the same rule: a vault client must never put a
password-equivalent value on an unencrypted connection.

## Actual

`bwcui login http://<host> <email>` is accepted. The CLI:

1. POSTs `/identity/accounts/prelogin` over clear TCP,
2. then POSTs `/identity/connect/token` with
   `password=<base64(masterPasswordHash)>` — the PBKDF2-derived value the
   server accepts instead of the master password — again over clear TCP.

Anyone on the path can capture that hash and log in as the user; it is not a
one-time value and it does not change unless the master password changes.

## Repro

```sh
cd /Users/art/projects/bitwarden-cui
python3 qa/scen/sec/plaintext_http.py
```

The script starts a local cleartext HTTP server that answers prelogin like
Vaultwarden and logs every body, then runs the CLI against it:

```
POST /identity/accounts/prelogin -> {"email":"victim@example.mail"}
POST /identity/connect/token -> grant_type=password&username=victim%40example.mail
  &password=0ghhbpsEmuTE%2BL5rDIKA2cXRUAG57C34%2FCs1OBNI1ro%3D&scope=api%20offline_access
  &client_id=desktop&deviceType=7...
VERDICT: password-equivalent hash sent over cleartext http: True
```

## Evidence

- `qa/scen/sec/plaintext_http.py` — the stub server and the CLI invocation.
- `qa/logs/sec/http-plaintext.log` — the requests it received, verbatim.
- `src/gui/auth.zig` — the GUI-side check the CLI does not have.

## Notes

The GUI's early check is the right behaviour, so this is an inconsistency
between the two front ends rather than a missing feature. A one-line rule in
the shared transport (`api.Env.fromBase` / the CLI's argument handling)
would be enough, plus a test that `login http://…` fails before any request
is made. Documented limitation? No: neither README nor SECURITY.md mentions
plain http.
