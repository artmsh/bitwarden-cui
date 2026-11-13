//! TOTP codes the way Bitwarden computes them (RFC 6238 + Steam Guard).
//!
//! Accepted forms of the stored key:
//! - `otpauth://totp/<label>?secret=..&algorithm=SHA1|SHA256|SHA512&digits=1..10&period=N`
//! - `steam://<base32 secret>` (5 characters from Steam's alphabet)
//! - a bare base32 secret (spaces and '=' padding ignored, any case)
const std = @import("std");
const secure = @import("secure.zig");

pub const Algorithm = enum { sha1, sha256, sha512 };

pub const Params = struct {
    /// Decoded secret, owned by the caller of `parse` (wipe + free).
    secret: []u8,
    algorithm: Algorithm = .sha1,
    digits: u8 = 6,
    period: u32 = 30,
    steam: bool = false,

    pub fn deinit(self: *Params, gpa: std.mem.Allocator) void {
        secure.free(gpa, self.secret);
        self.* = undefined;
    }
};

pub const Error = error{ InvalidTotp, OutOfMemory };

pub fn base32Decode(gpa: std.mem.Allocator, text: []const u8) Error![]u8 {
    var out = try gpa.alloc(u8, text.len * 5 / 8 + 1);
    errdefer secure.free(gpa, out);
    var acc: u32 = 0;
    var bits: u5 = 0;
    var n: usize = 0;
    for (text) |ch| {
        const v: u32 = switch (ch) {
            'A'...'Z' => ch - 'A',
            'a'...'z' => ch - 'a',
            '2'...'7' => ch - '2' + 26,
            ' ', '\t', '-', '=' => continue,
            else => return error.InvalidTotp,
        };
        acc = (acc << 5) | v;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            out[n] = @truncate(acc >> bits);
            n += 1;
            acc &= (@as(u32, 1) << bits) - 1;
        }
    }
    if (n == 0) return error.InvalidTotp;
    if (gpa.resize(out, n)) {
        out = out[0..n];
    } else {
        const exact = try gpa.dupe(u8, out[0..n]);
        secure.free(gpa, out);
        out = exact;
    }
    acc = 0;
    return out;
}

fn percentDecode(buf: []u8, s: []const u8) []u8 {
    var n: usize = 0;
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        if (s[i] == '%' and i + 2 < s.len) {
            if (std.fmt.parseInt(u8, s[i + 1 .. i + 3], 16)) |b| {
                buf[n] = b;
                n += 1;
                i += 2;
                continue;
            } else |_| {}
        }
        buf[n] = if (s[i] == '+') ' ' else s[i];
        n += 1;
    }
    return buf[0..n];
}

pub fn parse(gpa: std.mem.Allocator, key: []const u8) Error!Params {
    const k = std.mem.trim(u8, key, " \t\r\n");
    if (std.ascii.startsWithIgnoreCase(k, "steam://")) {
        return .{ .secret = try base32Decode(gpa, k["steam://".len..]), .steam = true, .digits = 5 };
    }
    if (std.ascii.startsWithIgnoreCase(k, "otpauth://")) {
        const q = std.mem.indexOfScalar(u8, k, '?') orelse return error.InvalidTotp;
        const query = k[q + 1 ..];
        var p: Params = .{ .secret = &.{} };
        var have_secret = false;
        errdefer if (have_secret) secure.free(gpa, p.secret);
        var it = std.mem.splitScalar(u8, query, '&');
        while (it.next()) |pair| {
            const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
            const name = pair[0..eq];
            var vbuf: [512]u8 = undefined;
            if (pair.len - eq - 1 > vbuf.len) return error.InvalidTotp;
            const value = percentDecode(&vbuf, pair[eq + 1 ..]);
            defer secure.zero(&vbuf);
            if (std.ascii.eqlIgnoreCase(name, "secret")) {
                if (have_secret) secure.free(gpa, p.secret);
                p.secret = try base32Decode(gpa, value);
                have_secret = true;
            } else if (std.ascii.eqlIgnoreCase(name, "algorithm")) {
                if (std.ascii.eqlIgnoreCase(value, "sha1")) p.algorithm = .sha1 else if (std.ascii.eqlIgnoreCase(value, "sha256")) p.algorithm = .sha256 else if (std.ascii.eqlIgnoreCase(value, "sha512")) p.algorithm = .sha512;
            } else if (std.ascii.eqlIgnoreCase(name, "digits")) {
                if (std.fmt.parseInt(u32, value, 10)) |d| {
                    p.digits = @intCast(std.math.clamp(d, 1, 10));
                } else |_| {}
            } else if (std.ascii.eqlIgnoreCase(name, "period")) {
                if (std.fmt.parseInt(u32, value, 10)) |d| {
                    if (d > 0) p.period = d;
                } else |_| {}
            }
        }
        if (!have_secret) return error.InvalidTotp;
        return p;
    }
    return .{ .secret = try base32Decode(gpa, k) };
}

fn hmacTrunc(comptime H: type, secret: []const u8, counter: u64) u32 {
    var msg: [8]u8 = undefined;
    std.mem.writeInt(u64, &msg, counter, .big);
    var mac: [H.mac_length]u8 = undefined;
    H.create(&mac, &msg, secret);
    defer secure.zero(&mac);
    const off = mac[mac.len - 1] & 0x0f;
    return std.mem.readInt(u32, mac[off..][0..4], .big) & 0x7fff_ffff;
}

/// Write the code for unix time `now` into `out` (at least 10 bytes).
pub fn code(p: *const Params, now: i64, out: []u8) []u8 {
    const counter: u64 = @intCast(@divFloor(@max(now, 0), p.period));
    const hmac = std.crypto.auth.hmac;
    var v: u32 = switch (p.algorithm) {
        .sha1 => hmacTrunc(hmac.HmacSha1, p.secret, counter),
        .sha256 => hmacTrunc(hmac.sha2.HmacSha256, p.secret, counter),
        .sha512 => hmacTrunc(hmac.sha2.HmacSha512, p.secret, counter),
    };
    if (p.steam) {
        const alphabet = "23456789BCDFGHJKMNPQRTVWXY";
        for (0..5) |i| {
            out[i] = alphabet[v % alphabet.len];
            v /= alphabet.len;
        }
        return out[0..5];
    }
    var n: u64 = v;
    var mod: u64 = 1;
    for (0..p.digits) |_| mod *= 10;
    n %= mod;
    var i: usize = p.digits;
    while (i > 0) {
        i -= 1;
        out[i] = '0' + @as(u8, @intCast(n % 10));
        n /= 10;
    }
    return out[0..p.digits];
}

/// Seconds left in the current period.
pub fn remaining(p: *const Params, now: i64) u32 {
    return p.period - @as(u32, @intCast(@mod(now, p.period)));
}

/// The share of the countdown ring still lit: seconds left of the code's
/// own period (0..1).
pub fn ringFraction(left: u32, period: u32) f32 {
    if (period == 0) return 0;
    return @as(f32, @floatFromInt(@min(left, period))) / @as(f32, @floatFromInt(period));
}

const testing = std.testing;

test "RFC 6238 appendix B" {
    const gpa = testing.allocator;
    const cases = [_]struct { t: i64, sha1: []const u8, sha256: []const u8, sha512: []const u8 }{
        .{ .t = 59, .sha1 = "94287082", .sha256 = "46119246", .sha512 = "90693936" },
        .{ .t = 1111111109, .sha1 = "07081804", .sha256 = "68084774", .sha512 = "25091201" },
        .{ .t = 1234567890, .sha1 = "89005924", .sha256 = "91819424", .sha512 = "93441116" },
        .{ .t = 20000000000, .sha1 = "65353130", .sha256 = "77737706", .sha512 = "47863826" },
    };
    // base32 of the ASCII seeds from the RFC
    const s1 = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8";
    const s256 = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA&digits=8&algorithm=SHA256";
    const s512 = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA&digits=8&algorithm=sha512";
    var p1 = try parse(gpa, s1);
    defer p1.deinit(gpa);
    var p2 = try parse(gpa, s256);
    defer p2.deinit(gpa);
    var p3 = try parse(gpa, s512);
    defer p3.deinit(gpa);
    var buf: [10]u8 = undefined;
    for (cases) |c| {
        try testing.expectEqualStrings(c.sha1, code(&p1, c.t, &buf));
        try testing.expectEqualStrings(c.sha256, code(&p2, c.t, &buf));
        try testing.expectEqualStrings(c.sha512, code(&p3, c.t, &buf));
    }
}

test "bare secret, steam, defaults" {
    const gpa = testing.allocator;
    var buf: [10]u8 = undefined;
    var p = try parse(gpa, "jbsw y3dp ehpk 3pxp");
    defer p.deinit(gpa);
    try testing.expectEqual(@as(u8, 6), p.digits);
    try testing.expectEqual(@as(u32, 30), p.period);
    try testing.expectEqual(@as(u32, 1), remaining(&p, 59));
    var s = try parse(gpa, "steam://JBSWY3DPEHPK3PXP");
    defer s.deinit(gpa);
    // oracle: Python hmac implementation of Steam Guard
    try testing.expectEqualStrings("2KM2P", code(&s, 1700000000, &buf));
    try testing.expectEqualStrings("2YXGV", code(&s, 59, &buf));
    try testing.expectError(error.InvalidTotp, parse(gpa, "not base32 !"));
    try testing.expectError(error.InvalidTotp, parse(gpa, "otpauth://totp/x?digits=6"));
}

