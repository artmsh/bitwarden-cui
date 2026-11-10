//! Platform-independent core: crypto, protocol, vault model.
pub const secure = @import("secure.zig");
pub const crypto = @import("crypto.zig");
pub const rsa = @import("rsa.zig");

test {
    _ = secure;
    _ = crypto;
    _ = rsa;
}
