//! Platform-independent core: crypto, protocol, vault model.
pub const secure = @import("secure.zig");
pub const crypto = @import("crypto.zig");
pub const rsa = @import("rsa.zig");
pub const totp = @import("totp.zig");
pub const generator = @import("generator.zig");
pub const jsonx = @import("jsonx.zig");
pub const api = @import("api.zig");
pub const vault = @import("vault.zig");
pub const edit = @import("edit.zig");
pub const store = @import("store.zig");
pub const session = @import("session.zig");
pub const twofactor = @import("twofactor.zig");
pub const trust = @import("trust.zig");

test {
    _ = secure;
    _ = crypto;
    _ = rsa;
    _ = totp;
    _ = generator;
    _ = jsonx;
    _ = api;
    _ = vault;
    _ = edit;
    _ = store;
    _ = session;
    _ = twofactor;
    _ = trust;
    _ = touchid;
    _ = @import("qa_regressions.zig");
}

pub const touchid = @import("touchid.zig");
