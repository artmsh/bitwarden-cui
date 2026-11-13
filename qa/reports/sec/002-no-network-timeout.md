# No network timeout: login hangs forever on a silent or blackholed server
- Severity: major
- Area: login | sync
- Expected: a login or sync against a server that never answers gives up after a bounded time and says so. Bitwarden's own clients use a request timeout; a UI that shows "Log in" loading forever is indistinguishable from a frozen app.
- Actual: the HTTP client is created with Zig's default `timeout: Io.Timeout = .none` and nothing overrides it, so a TCP connect or an HTTP response can block indefinitely. Measured: 45 s against a server that accepts and never answers, still waiting when the test harness killed it; more than 20 s against a blackholed address (10.255.255.1) where the TCP connect never completes.

## Repro

```sh
qa/scen/sec/tls_matrix.sh
# relevant lines in qa/logs/sec/tls/tls-matrix.log:
#   note slow-server: still waiting after 45.0s, killed by the harness (no request timeout in the client)
#   note blackholed-connect: still waiting after 20.0s (no connect timeout) — same finding as slow-server
```

Manual:
```sh
python3 qa/scen/sec/fixtures/server.py http 39500 /tmp/slow.log --mode slow --delay 120 &
mkdir -p tmp/sec/slow-home
BWCUI_HOME=$PWD/tmp/sec/slow-home BWCUI_PASSWORD=unused zig-out/bin/bwcui login http://127.0.0.1:39500 nobody@example.invalid
# keeps running; needs ^C
```

## Evidence

- `qa/logs/sec/tls/tls-matrix.log` (slow-server, blackholed-connect notes)
- `vendor/zigstd/http_client.zig:1447` — `timeout: Io.Timeout = .none` in `ConnectTcpOptions`; `src/api.zig` `Http.send` passes no timeout and only `.keep_alive`, `.headers`, `.response_writer`.

## Notes

Does not damage data or leak a secret. It does keep the app in a state where the user cannot tell "wrong password" from "network gone", and the GUI's worker thread stays busy, so the "Log in" button spins indefinitely and Lock/Quit handling is the only way out. A connect timeout plus a whole-request timeout in `src/api.zig` (mapped to an error the worker already knows how to phrase) would fix both the hang and, with it, most of 003.
