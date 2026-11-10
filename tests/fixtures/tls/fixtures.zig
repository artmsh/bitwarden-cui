//! example.com's chain as its server sent it on 2026-11-10 (leaf valid
//! 2026-09-26 .. 2026-12-25), and a self-signed certificate for localhost
//! (key discarded). Refresh: tests/fixtures/tls/capture.sh
pub const host = "example.com";
pub const chain = [_][]const u8{
    @embedFile("example-com-0.der"),
    @embedFile("example-com-1.der"),
    @embedFile("example-com-2.der"),
    @embedFile("example-com-3.der"),
};
/// 2026-11-10T12:00:00Z, inside the leaf's validity
pub const at_unix: f64 = 1794312000;
/// 2026-12-27T00:00:00Z, after the leaf expired
pub const expired_unix: f64 = 1798329600;
pub const self_signed = @embedFile("self-signed-localhost.der");
