//! Zig 0.17.1's HTTP and TLS clients, patched so that the operating system
//! decides whether a server certificate is trusted (README.md here).
pub const HttpClient = @import("http_client.zig");
pub const TlsClient = @import("tls_client.zig");
