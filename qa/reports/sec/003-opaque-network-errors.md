# Opaque "Network" errors: every transport failure looks the same, and the TLS 1.2+ECDSA limitation is unintelligible
- Severity: minor
- Area: login | tls
- Expected: a failed connection tells the user something actionable, and the worker's existing "Cannot reach the server (…)" mapping is used. A documented limitation (TLS 1.2 with an ECDSA-only server) should at least not look like a generic network fault.
- Actual: the CLI prints `login failed: Network ` — Zig's error name, an empty detail and a trailing space; the login window shows `Failed: Network`. Connection refused, unknown host name, a server that closes the handshake, a server that wants a client certificate, and the documented TLS 1.2 + ECDSA limitation are all byte-identical. `src/worker.zig:316` has a detailed mapping for `error.ConnectionRefused`, `error.UnknownHostName`, `error.ConnectionTimedOut`, etc., but the client collapses every transport failure to `error.Network` (`src/api.zig:137` returns `error.Network` unless the trust code rejected the chain), so that mapping never fires.

## Repro

```sh
qa/scen/sec/tls_matrix.sh
# qa/logs/sec/tls/tls-matrix.log, section 2 and 3:
#   note connection-refused: network-opaque, exit 1 — 'bwcui: login failed: Network '
#   note unknown-host:     network-opaque, exit 1 — 'bwcui: login failed: Network '
#   note server-closes-in-handshake: network-opaque — 'bwcui: login failed: Network '
#   note tls12-ecdsa (documented limitation): ... 'bwcui: login failed: Network '
#   window, TLS1.2+ECDSA (documented limitation): 'Failed: Network' — no hint why
#   window, connection refused: 'Failed: Network' — no hint why
```

One case at a time:
```sh
mkdir -p tmp/sec/h1
BWCUI_HOME=$PWD/tmp/sec/h1 BWCUI_PASSWORD=unused zig-out/bin/bwcui login https://127.0.0.1:1 x@example.invalid
# bwcui: login failed: Network            (exit 1)
```

## Evidence

- `qa/logs/sec/tls/tls-matrix.log`
- `src/api.zig:137` — `catch return if (trust.wasRejected()) error.CertificateNotTrusted else error.Network`
- `src/worker.zig:316-318` — the granular messages
- `src/cli.zig:27-30` — `detail()` only has a string for `CertificateNotTrusted`; for `Network` it prints whatever `Session.lastError()` holds, which is empty

## Notes

Cosmetic on its own, but it is what makes the documented TLS 1.2 + ECDSA limitation look like a server problem, and it hides configuration mistakes (wrong port, wrong host name, firewall). The error text also carries a stray trailing space and no hint at all. Preserving the underlying error (`error.ConnectionRefused` etc.) in `api.zig` and phrasing it in `worker.zig`/CLI would fix it without new UI.
