# Patched copies of Zig 0.17.1's HTTP and TLS clients

`http_client.zig` is `lib/std/http/Client.zig` and `tls_client.zig` is `lib/std/crypto/tls/Client.zig`, both from Zig 0.17.1 (MIT, `LICENSE`). `../zigstd.patch` is the complete diff against upstream. `tools/vendor_zigstd.py` re-creates both files from the installed Zig and refuses any other Zig version. Each file also stops compilation under another Zig version, so an upgrade has to re-vendor.

## Why

On macOS, std decides whether a server certificate is trusted from a `Certificate.Bundle`. It fills the bundle by reading every certificate in `/System/Library/Keychains/SystemRootCertificates.keychain` and `/Library/Keychains/System.keychain`. That has two consequences:

- Trust settings are ignored, so a certificate marked *Never Trust* is still accepted.
- The login keychain is never read.

It also skips the checks macOS applies to TLS server certificates, such as extended key usage and validity limits. std's client also took its "now" for expiry checks once, at its first HTTPS request.

## What the patch changes

- **`tls_client.zig`** gets a new `Options.ca` variant, `.platform`.
  - The handshake hands the platform verifier every certificate the server sent, in the order sent, together with the host name.
  - Zig no longer checks chain links or the host name itself.
  - It still parses the server's own (first) certificate and verifies the handshake signature (`CertificateVerify` in TLS 1.3, `ServerKeyExchange` in TLS 1.2) against that certificate's key. Trusting a chain therefore still requires the server to hold its private key.
- **`http_client.zig`**:
  - Replaces `ca_bundle`, `ca_bundle_lock` and `now` with a required `verify_chain` function.
  - Builds every TLS connection with `.ca = .{ .platform = verify_chain }` and the current wall-clock time.
  - Drops the keychain-file rescan.
- **`client_request`.** `std.http.BodyWriter.client_request` is typed as std's own `Request`, so the patched client leaves it null. It clears `payload_pending` itself after a body is complete, which keeps connection reuse as it was.

The app passes `src/trust.zig`'s `verify`, which calls `src/platform/trust.c`. That file runs `SecTrustEvaluateWithError` with `SecPolicyCreateSSL(true, host)`, the same evaluation Safari and URLSession clients get.

## Tests

- **`src/trust.zig` unit tests** evaluate a captured public chain (`tests/fixtures/tls`) at a fixed time. The chain must be accepted for its own host and rejected for another host and after its leaf expires. A self-signed certificate, an empty chain and garbage must all be rejected.
- **`tests/tls-trust.sh`** runs the whole handshake. It points the CLI at local servers with untrusted certificates, over TLS 1.3 (ECDSA) and TLS 1.2 (RSA), and expects macOS's own reason in the error.

Three mutations were checked against these tests, and each one made them fail:

- dropping the verifier call;
- ignoring the host name;
- accepting every chain.
