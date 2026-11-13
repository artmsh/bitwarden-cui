//! Whether a server's TLS certificate chain is trusted is macOS's call
//! (src/platform/trust.c: SecTrustEvaluateWithError, SSL policy for the
//! host). The patched TLS client (vendor/zigstd) hands every chain here;
//! it still checks the handshake signature against the leaf's key itself.
const std = @import("std");

extern fn bwp_trust_evaluate(
    certs: [*]const [*]const u8,
    lens: [*]const usize,
    n: usize,
    host: [*]const u8,
    host_len: usize,
    at_unix: f64,
    why: [*]u8,
    why_cap: usize,
) c_int;

/// macOS's reason for the last rejection on this thread, for the UI.
threadlocal var why_buf: [256]u8 = undefined;
threadlocal var why_len: usize = 0;
threadlocal var rejected: bool = false;

/// The verifier the HTTP client calls during each TLS handshake.
pub fn verify(chain: []const []const u8, host: []const u8) error{TlsCertificateNotVerified}!void {
    return verifyAt(chain, host, 0);
}

/// `at_unix` > 0 evaluates at that time instead of now (tests).
pub fn verifyAt(chain: []const []const u8, host: []const u8, at_unix: f64) error{TlsCertificateNotVerified}!void {
    var ptrs: [16][*]const u8 = undefined;
    var lens: [16]usize = undefined;
    if (chain.len == 0 or chain.len > ptrs.len) return reject("the server sent no certificate, or too many");
    for (chain, 0..) |der, i| {
        ptrs[i] = der.ptr;
        lens[i] = der.len;
    }
    if (bwp_trust_evaluate(&ptrs, &lens, chain.len, host.ptr, host.len, at_unix, &why_buf, why_buf.len) != 1) {
        why_len = std.mem.indexOfScalar(u8, &why_buf, 0) orelse why_buf.len;
        rejected = true;
        return error.TlsCertificateNotVerified;
    }
}

fn reject(why: []const u8) error{TlsCertificateNotVerified} {
    const n = @min(why.len, why_buf.len);
    @memcpy(why_buf[0..n], why[0..n]);
    why_len = n;
    rejected = true;
    return error.TlsCertificateNotVerified;
}

/// Forget an earlier rejection (before a request).
pub fn clear() void {
    rejected = false;
    why_len = 0;
}

/// Whether a handshake on this thread was rejected since `clear`.
pub fn wasRejected() bool {
    return rejected;
}

/// A rejection seen on another thread (the HTTP client runs each request
/// as its own task), made this thread's.
pub const Snapshot = struct { rejected: bool = false, why: [256]u8 = undefined, len: usize = 0 };

pub fn snapshot() Snapshot {
    var s: Snapshot = .{ .rejected = rejected, .len = why_len };
    @memcpy(s.why[0..why_len], why_buf[0..why_len]);
    return s;
}

pub fn adopt(s: *const Snapshot) void {
    rejected = s.rejected;
    why_len = s.len;
    @memcpy(why_buf[0..s.len], s.why[0..s.len]);
}

pub fn lastFailure() []const u8 {
    return why_buf[0..why_len];
}

// Chains captured from public servers (tests/fixtures/tls/); each is
// evaluated at a time inside its validity, so the tests do not expire.
const fixtures = @import("tls_fixtures");

test "macOS trusts a public chain for its own host name" {
    try verifyAt(&fixtures.chain, fixtures.host, fixtures.at_unix);
}

test "the same chain is rejected for another host name, with macOS's reason" {
    clear();
    try std.testing.expectError(error.TlsCertificateNotVerified, verifyAt(&fixtures.chain, "bitwarden-cui.invalid", fixtures.at_unix));
    try std.testing.expect(wasRejected());
    try std.testing.expect(lastFailure().len > 0);
}

test "the chain is rejected after its leaf expires" {
    try std.testing.expectError(error.TlsCertificateNotVerified, verifyAt(&fixtures.chain, fixtures.host, fixtures.expired_unix));
}

test "a self-signed certificate macOS does not trust is rejected" {
    try std.testing.expectError(error.TlsCertificateNotVerified, verifyAt(&.{fixtures.self_signed}, "localhost", 0));
}

test "an empty chain and garbage are rejected" {
    try std.testing.expectError(error.TlsCertificateNotVerified, verify(&.{}, "example.com"));
    try std.testing.expectError(error.TlsCertificateNotVerified, verify(&.{"not a certificate"}, "example.com"));
}
