# TLS/certificate validation: matrix and host-matching verification
- Severity: none (verification record — no bypass found)
- Area: tls
- Expected: every server whose certificate macOS does not trust is refused; macOS's own reason is shown in the CLI and the login window; a trusted chain is accepted only for a host name it covers; the TLS handshake signature is still verified.
- Actual: as expected for all 29 checks. No case accepted an untrusted certificate, no case accepted a wrong host name, no crash and no confusing rejection text on the certificate path.

## What was run

```sh
qa/scen/sec/tls_matrix.sh          # 29 passed, 0 failed, 13 notes
```

Fixtures: `qa/scen/sec/fixtures/certs.py` generates a throwaway CA and leaves (valid / expired / not-yet-valid / SAN mismatch / name-constrained intermediate / self-signed RSA / self-signed ECDSA); `qa/scen/sec/fixtures/server.py` is a controllable TLS and HTTP server; `qa/scen/sec/fixtures/trustcheck.py` links the real `src/platform/trust.c` and asks macOS for a verdict at a chosen time (used where a real handshake cannot expose the reason, see below).

Logs: `qa/logs/sec/tls/tls-matrix.log`, per-case CLI output in `tmp/sec/tls/cases/`.

## Certificate rejections over a real handshake (TLS 1.3 unless noted)

| case | CLI result (exit 1) |
|---|---|
| self-signed RSA | CertificateNotTrusted “localhost” certificate is not trusted |
| self-signed ECDSA | same reason |
| untrusted CA, valid leaf | same reason |
| expired leaf | same reason (expiry masked by the untrusted root — macOS order, see notes) |
| not-yet-valid leaf | same reason |
| SAN mismatch (CN other.example, URL localhost) | “other.example” certificate is not trusted |
| name-constrained intermediate, full chain served | “localhost” certificate is not standards compliant |
| IP-literal URL https://127.0.0.1:PORT | “localhost” certificate is not trusted |
| TLS 1.2, self-signed RSA | “localhost” certificate is not trusted |
| TLS 1.2, ECDSA only (documented limitation) | refused, but CLI prints “login failed: Network ” — see 003 |
| server requires a client certificate | refused (Network) |
| TLS 1.2, static-RSA cipher only | refused (Network) |

The login window (harness `login-error`, hidden window) shows `Secure connection failed: “localhost” certificate is not trusted` for the untrusted-CA case, and it refuses a non-https server address before touching the network (`Enter the server address, starting with https://`).

## Host matching in the real trust code (trusted chains)

`qa/scen/sec/fixtures/trustcheck.py` calls `bwp_trust_evaluate` exactly as the TLS client does, against the captured example.com chain (trusted, evaluated at 2026-11-10T12:00Z) and the live vault.example chain:

| host | verdict |
|---|---|
| example.com | ACCEPTED |
| EXAMPLE.COM | ACCEPTED (macOS case-insensitive) |
| example.com. (trailing dot) | ACCEPTED |
| www.example.com / sub.example.com | ACCEPTED (*.example.com) |
| evil.example | REJECTED “example.com” certificate name does not match input |
| 93.184.215.14 (IP for a DNS-only name) | REJECTED name does not match |
| example.com after expiry (evaluated 2026-12-27) | REJECTED “example.com” certificate is expired |
| localhost with the self-signed fixture | REJECTED “localhost” certificate is not standards compliant |
| empty chain / unreadable DER | REJECTED “the server sent no certificate…” / “macOS cannot read” |
| vault.example / VAULT.EXAMPLE / vault.example. | ACCEPTED |
| wrong.example with the vault.example chain | REJECTED name does not match |

## Notes and limits

- **A refusal is honest.** The trust decision is macOS's (`SecTrustEvaluateWithError`), and no configuration tried here made an untrusted chain pass. That matches the intent in SECURITY.md.
- **The trusted path cannot be exercised automatically in this session.** It needs a CA in the login keychain, which needs an interactive password (`tests/trust-settings.sh` by hand). The positive cases above use already-trusted public certificates through the real trust code, not a real handshake.
- **Expiry is invisible end-to-end.** With an untrusted root macOS reports the root before the leaf expiry, so an expired self-signed server looks like any untrusted server; the unit tests in `src/trust.zig` and the `trustcheck` run at a fixed time cover the expiry reason itself.
- **TLS 1.2 + ECDSA** is the documented limitation; it is refused (never accepted) but the message is opaque — filed as 003.
- **Certificate/key mismatch** (server presents a certificate that does not match its key) is not reproducible with a normal TLS server: python/openssl refuse to start one. The handshake-signature check in `vendor/zigstd/tls_client.zig` is therefore not exercised by this matrix; recorded as a coverage gap, not a defect.
