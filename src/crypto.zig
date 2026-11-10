//! Bitwarden client cryptography on top of std.crypto.
//!
//! - Master key: PBKDF2-SHA256(password, lower(trim(email))) or
//!   Argon2id(password, SHA256(lower(trim(email)))).
//! - Server auth hash: base64(PBKDF2-SHA256(master_key, password, 1)).
//! - Stretched master key: HKDF-Expand(master_key, "enc"|"mac", 32) — Expand
//!   only, the master key is used directly as the PRK.
//! - EncString type 2: "2.<b64 iv>|<b64 ct>|<b64 mac>", AES-256-CBC/PKCS#7 with
//!   HMAC-SHA256(mac_key, iv || ct). The MAC is checked in constant time before
//!   any decryption or padding check.
//! - EncString type 0 (legacy, no MAC) is accepted only for keys that have no
//!   MAC half, as the official clients do.
//! - RSA (types 3/4/5/6) lives in rsa.zig.
const std = @import("std");
const secure = @import("secure.zig");

const Aes256 = std.crypto.core.aes.Aes256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const Sha256 = std.crypto.hash.sha2.Sha256;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const b64 = std.base64.standard;

pub const Error = error{
    InvalidEncString,
    UnsupportedEncType,
    MacMismatch,
    BadPadding,
    InvalidKey,
    KeyTypeMismatch,
    WeakKdf,
    UnsupportedKdf,
} || std.mem.Allocator.Error;

// ------------------------------------------------------------------------
// keys

/// A Bitwarden symmetric key: 32 bytes of AES key and (normally) 32 bytes of
/// HMAC key. Wipe it with `wipe` when done.
pub const SymmetricKey = struct {
    enc: [32]u8,
    mac: [32]u8,
    has_mac: bool,

    pub fn fromBytes(bytes: []const u8) Error!SymmetricKey {
        var k: SymmetricKey = .{ .enc = undefined, .mac = undefined, .has_mac = false };
        switch (bytes.len) {
            64 => {
                @memcpy(&k.enc, bytes[0..32]);
                @memcpy(&k.mac, bytes[32..64]);
                k.has_mac = true;
            },
            32 => {
                @memcpy(&k.enc, bytes[0..32]);
                @memset(&k.mac, 0);
            },
            else => return error.InvalidKey,
        }
        return k;
    }

    /// 64 bytes enc||mac (only valid for keys with a MAC half).
    pub fn toBytes(self: *const SymmetricKey, out: *[64]u8) void {
        @memcpy(out[0..32], &self.enc);
        @memcpy(out[32..64], &self.mac);
    }

    pub fn wipe(self: *SymmetricKey) void {
        secure.zero(std.mem.asBytes(self));
    }
};

// ------------------------------------------------------------------------
// KDF

pub const Kdf = union(enum) {
    pbkdf2: struct { iterations: u32 },
    argon2id: struct { iterations: u32, memory_mib: u32, parallelism: u32 },

    /// Bitwarden kdf type numbers: 0 = PBKDF2-SHA256, 1 = Argon2id.
    pub fn fromServer(kdf_type: i64, iterations: ?i64, memory: ?i64, parallelism: ?i64) Error!Kdf {
        switch (kdf_type) {
            0 => return .{ .pbkdf2 = .{ .iterations = std.math.cast(u32, iterations orelse return error.WeakKdf) orelse return error.WeakKdf } },
            1 => return .{ .argon2id = .{
                .iterations = std.math.cast(u32, iterations orelse return error.WeakKdf) orelse return error.WeakKdf,
                .memory_mib = std.math.cast(u32, memory orelse return error.WeakKdf) orelse return error.WeakKdf,
                .parallelism = std.math.cast(u32, parallelism orelse return error.WeakKdf) orelse return error.WeakKdf,
            } },
            else => return error.UnsupportedKdf,
        }
    }

    /// The same bounds the official clients enforce. The lower bounds stop a
    /// malicious server from downgrading the KDF; the upper bounds stop it
    /// from making the client spin or allocate without limit.
    pub fn validate(self: Kdf) Error!void {
        switch (self) {
            .pbkdf2 => |p| if (p.iterations < 5000 or p.iterations > 2_000_000) return error.WeakKdf,
            .argon2id => |a| {
                if (a.iterations < 2 or a.iterations > 10) return error.WeakKdf;
                if (a.memory_mib < 16 or a.memory_mib > 1024) return error.WeakKdf;
                if (a.parallelism < 1 or a.parallelism > 16) return error.WeakKdf;
            },
        }
    }

    pub fn typeNumber(self: Kdf) u8 {
        return switch (self) {
            .pbkdf2 => 0,
            .argon2id => 1,
        };
    }
};

/// Lowercase and trim an email address the way the official clients do
/// (`email.trim().toLowerCase()`). ASCII only; `normalizeEmailAlloc` in
/// platform code handles non-ASCII addresses through CoreFoundation.
pub fn normalizeEmailAscii(out: []u8, email: []const u8) ?[]u8 {
    const t = std.mem.trim(u8, email, " \t\r\n\x0b\x0c");
    if (t.len > out.len) return null;
    for (t, 0..) |ch, i| {
        if (ch >= 0x80) return null;
        out[i] = std.ascii.toLower(ch);
    }
    return out[0..t.len];
}

/// Derive the 32-byte master key. `salt_email` must already be normalized.
pub fn deriveMasterKey(
    io: std.Io,
    password: []const u8,
    salt_email: []const u8,
    kdf: Kdf,
) (Error || error{KdfFailed})![32]u8 {
    try kdf.validate();
    var key: [32]u8 = undefined;
    switch (kdf) {
        .pbkdf2 => |p| std.crypto.pwhash.pbkdf2(&key, password, salt_email, p.iterations, HmacSha256) catch return error.KdfFailed,
        .argon2id => |a| {
            var salt: [32]u8 = undefined;
            Sha256.hash(salt_email, &salt, .{});
            // the work area (memory_mib) is big enough to come from mmap:
            // wiped, then unmapped (secure.allocator)
            std.crypto.pwhash.argon2.kdf(secure.allocator, &key, password, &salt, .{
                .t = a.iterations,
                .m = a.memory_mib * 1024,
                .p = @intCast(a.parallelism),
            }, .argon2id, io) catch return error.KdfFailed;
        },
    }
    return key;
}

/// The hash sent to the server as the "password" of the token request.
pub fn masterPasswordHash(master_key: *const [32]u8, password: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.pwhash.pbkdf2(&out, master_key, password, 1, HmacSha256) catch unreachable;
    return out;
}

/// HKDF-Expand the master key into an enc/mac key pair.
pub fn stretchMasterKey(master_key: *const [32]u8) SymmetricKey {
    var k: SymmetricKey = .{ .enc = undefined, .mac = undefined, .has_mac = true };
    HkdfSha256.expand(&k.enc, "enc", master_key.*);
    HkdfSha256.expand(&k.mac, "mac", master_key.*);
    return k;
}

// ------------------------------------------------------------------------
// EncString

pub const EncType = enum(u8) {
    aes_cbc256_b64 = 0,
    aes_cbc128_hmac_sha256_b64 = 1,
    aes_cbc256_hmac_sha256_b64 = 2,
    rsa2048_oaep_sha256_b64 = 3,
    rsa2048_oaep_sha1_b64 = 4,
    rsa2048_oaep_sha256_hmac_sha256_b64 = 5,
    rsa2048_oaep_sha1_hmac_sha256_b64 = 6,
    cose_encrypt0 = 7,
    _,
};

/// A parsed EncString. The slices point into the original text (still
/// base64); nothing is allocated.
pub const EncString = struct {
    enc_type: EncType,
    iv: []const u8 = "",
    data: []const u8 = "",
    mac: []const u8 = "",

    pub fn parse(s: []const u8) Error!EncString {
        var enc_type: EncType = undefined;
        var body: []const u8 = undefined;
        if (std.mem.indexOfScalar(u8, s, '.')) |dot| {
            const t = std.fmt.parseInt(u8, s[0..dot], 10) catch return error.InvalidEncString;
            enc_type = @enumFromInt(t);
            body = s[dot + 1 ..];
        } else {
            // headerless legacy form: 3 pieces = type 1, else type 0
            const pieces = std.mem.count(u8, s, "|") + 1;
            enc_type = if (pieces == 3) .aes_cbc128_hmac_sha256_b64 else .aes_cbc256_b64;
            body = s;
        }
        var it = std.mem.splitScalar(u8, body, '|');
        var parts: [3][]const u8 = .{ "", "", "" };
        var n: usize = 0;
        while (it.next()) |p| {
            if (n == 3) return error.InvalidEncString;
            parts[n] = p;
            n += 1;
        }
        switch (enc_type) {
            .aes_cbc256_b64 => {
                if (n != 2) return error.InvalidEncString;
                return .{ .enc_type = enc_type, .iv = parts[0], .data = parts[1] };
            },
            .aes_cbc128_hmac_sha256_b64, .aes_cbc256_hmac_sha256_b64 => {
                if (n != 3) return error.InvalidEncString;
                return .{ .enc_type = enc_type, .iv = parts[0], .data = parts[1], .mac = parts[2] };
            },
            .rsa2048_oaep_sha256_b64, .rsa2048_oaep_sha1_b64 => {
                if (n != 1) return error.InvalidEncString;
                return .{ .enc_type = enc_type, .data = parts[0] };
            },
            .rsa2048_oaep_sha256_hmac_sha256_b64, .rsa2048_oaep_sha1_hmac_sha256_b64 => {
                // the MAC part of these deprecated types is ignored by the official clients
                if (n != 2) return error.InvalidEncString;
                return .{ .enc_type = enc_type, .data = parts[0], .mac = parts[1] };
            },
            else => return error.UnsupportedEncType,
        }
    }

    pub fn isRsa(self: EncString) bool {
        return switch (self.enc_type) {
            .rsa2048_oaep_sha256_b64, .rsa2048_oaep_sha1_b64, .rsa2048_oaep_sha256_hmac_sha256_b64, .rsa2048_oaep_sha1_hmac_sha256_b64 => true,
            else => false,
        };
    }
};

pub fn b64DecodeAlloc(gpa: std.mem.Allocator, s: []const u8) (std.mem.Allocator.Error || error{InvalidBase64})![]u8 {
    const n = b64.Decoder.calcSizeForSlice(s) catch return error.InvalidBase64;
    const out = try gpa.alloc(u8, n);
    errdefer gpa.free(out);
    b64.Decoder.decode(out, s) catch return error.InvalidBase64;
    return out;
}

fn b64DecodeFixed(comptime N: usize, s: []const u8) Error![N]u8 {
    const n = b64.Decoder.calcSizeForSlice(s) catch return error.InvalidEncString;
    if (n != N) return error.InvalidEncString;
    var out: [N]u8 = undefined;
    b64.Decoder.decode(&out, s) catch return error.InvalidEncString;
    return out;
}

pub fn b64EncodeAlloc(gpa: std.mem.Allocator, data: []const u8) std.mem.Allocator.Error![]u8 {
    const out = try gpa.alloc(u8, b64.Encoder.calcSize(data.len));
    _ = b64.Encoder.encode(out, data);
    return out;
}

/// Decrypt a symmetric EncString (type 0 or 2). The result is allocated with
/// `gpa` (use a wiping allocator for secrets).
pub fn decrypt(gpa: std.mem.Allocator, key: *const SymmetricKey, enc: EncString) Error![]u8 {
    switch (enc.enc_type) {
        .aes_cbc256_hmac_sha256_b64 => if (!key.has_mac) return error.KeyTypeMismatch,
        .aes_cbc256_b64 => if (key.has_mac) return error.KeyTypeMismatch,
        else => return error.UnsupportedEncType,
    }
    const iv = try b64DecodeFixed(16, enc.iv);
    const ct = b64DecodeAlloc(gpa, enc.data) catch |e| switch (e) {
        error.InvalidBase64 => return error.InvalidEncString,
        else => |x| return x,
    };
    defer gpa.free(ct);
    if (ct.len == 0 or ct.len % 16 != 0) return error.InvalidEncString;

    if (enc.enc_type == .aes_cbc256_hmac_sha256_b64) {
        const mac = try b64DecodeFixed(32, enc.mac);
        var h = HmacSha256.init(&key.mac);
        h.update(&iv);
        h.update(ct);
        var want: [32]u8 = undefined;
        h.final(&want);
        if (!std.crypto.timing_safe.eql([32]u8, want, mac)) return error.MacMismatch;
    }

    const out = try gpa.alloc(u8, ct.len);
    errdefer {
        secure.zero(out);
        gpa.free(out);
    }
    const n = try cbcDecrypt(&key.enc, &iv, ct, out);
    if (n == out.len) return out;
    // shrink: copy into an exact-size buffer so the caller frees what it got
    const exact = try gpa.alloc(u8, n);
    @memcpy(exact, out[0..n]);
    secure.zero(out);
    gpa.free(out);
    return exact;
}

/// Decrypt a type-2 EncString given as text.
pub fn decryptStr(gpa: std.mem.Allocator, key: *const SymmetricKey, s: []const u8) Error![]u8 {
    return decrypt(gpa, key, try EncString.parse(s));
}

/// AES-256-CBC decrypt `ct` into `out` (same length) and strip PKCS#7
/// padding. Returns the plaintext length.
fn cbcDecrypt(key: *const [32]u8, iv: *const [16]u8, ct: []const u8, out: []u8) Error!usize {
    var ctx = Aes256.initDec(key.*);
    defer secure.zero(std.mem.asBytes(&ctx));
    var prev: [16]u8 = iv.*;
    var i: usize = 0;
    while (i < ct.len) : (i += 16) {
        const block: *const [16]u8 = ct[i..][0..16];
        var plain: [16]u8 = undefined;
        ctx.decrypt(&plain, block);
        for (0..16) |j| out[i + j] = plain[j] ^ prev[j];
        prev = block.*;
        secure.zero(&plain);
    }
    // Padding is checked only after the MAC verified, so a padding oracle is
    // not reachable for MACed types; the comparison is still branch-free.
    const pad = out[ct.len - 1];
    var bad: u8 = @intFromBool(pad == 0 or pad > 16);
    const p: usize = if (pad == 0 or pad > 16) 1 else pad;
    for (out[ct.len - p ..]) |b| bad |= b ^ pad;
    if (bad != 0) return error.BadPadding;
    return ct.len - p;
}

pub fn randomBytes(buf: []u8) void {
    std.c.arc4random_buf(buf.ptr, buf.len);
}

/// Encrypt to a type-2 EncString ("2.iv|ct|mac"). The returned text is not
/// secret; it is allocated with `gpa`.
pub fn encrypt(gpa: std.mem.Allocator, key: *const SymmetricKey, plain: []const u8) Error![]u8 {
    if (!key.has_mac) return error.KeyTypeMismatch;
    var iv: [16]u8 = undefined;
    randomBytes(&iv);
    return encryptWithIv(gpa, key, plain, iv);
}

pub fn encryptWithIv(gpa: std.mem.Allocator, key: *const SymmetricKey, plain: []const u8, iv: [16]u8) Error![]u8 {
    const pad: u8 = @intCast(16 - plain.len % 16);
    const ct = try gpa.alloc(u8, plain.len + pad);
    defer gpa.free(ct);
    {
        var ctx = Aes256.initEnc(key.enc);
        defer secure.zero(std.mem.asBytes(&ctx));
        var prev = iv;
        var i: usize = 0;
        while (i < ct.len) : (i += 16) {
            var block: [16]u8 = undefined;
            for (0..16) |j| {
                const k = i + j;
                const b = if (k < plain.len) plain[k] else pad;
                block[j] = b ^ prev[j];
            }
            ctx.encrypt(ct[i..][0..16], &block);
            prev = ct[i..][0..16].*;
            secure.zero(&block);
        }
    }
    var mac: [32]u8 = undefined;
    var h = HmacSha256.init(&key.mac);
    h.update(&iv);
    h.update(ct);
    h.final(&mac);

    const iv_len = b64.Encoder.calcSize(16);
    const ct_len = b64.Encoder.calcSize(ct.len);
    const mac_len = b64.Encoder.calcSize(32);
    const out = try gpa.alloc(u8, 2 + iv_len + 1 + ct_len + 1 + mac_len);
    out[0] = '2';
    out[1] = '.';
    var o: usize = 2;
    o += b64.Encoder.encode(out[o..][0..iv_len], &iv).len;
    out[o] = '|';
    o += 1;
    o += b64.Encoder.encode(out[o..][0..ct_len], ct).len;
    out[o] = '|';
    o += 1;
    o += b64.Encoder.encode(out[o..][0..mac_len], &mac).len;
    std.debug.assert(o == out.len);
    return out;
}

/// Decrypt an EncString that wraps a symmetric key (user key, org key, item
/// key) and return the key.
pub fn decryptKey(gpa: std.mem.Allocator, wrapping: *const SymmetricKey, s: []const u8) Error!SymmetricKey {
    const raw = try decryptStr(gpa, wrapping, s);
    defer {
        secure.zero(raw);
        gpa.free(raw);
    }
    return SymmetricKey.fromBytes(raw);
}

/// Decrypt the protected user key with the master key. Type 2 is wrapped by
/// the stretched master key; legacy type 0 by the bare master key.
pub fn unwrapUserKey(gpa: std.mem.Allocator, master_key: *const [32]u8, protected_key: []const u8) Error!SymmetricKey {
    const enc = try EncString.parse(protected_key);
    switch (enc.enc_type) {
        .aes_cbc256_hmac_sha256_b64 => {
            var stretched = stretchMasterKey(master_key);
            defer stretched.wipe();
            const raw = try decrypt(gpa, &stretched, enc);
            defer {
                secure.zero(raw);
                gpa.free(raw);
            }
            return SymmetricKey.fromBytes(raw);
        },
        .aes_cbc256_b64 => {
            var mk = try SymmetricKey.fromBytes(master_key);
            defer mk.wipe();
            const raw = try decrypt(gpa, &mk, enc);
            defer {
                secure.zero(raw);
                gpa.free(raw);
            }
            return SymmetricKey.fromBytes(raw);
        },
        else => return error.UnsupportedEncType,
    }
}

// ------------------------------------------------------------------------
// tests (vectors produced by Python `cryptography` 50, see tests/vectors.py)

const testing = std.testing;

test "stretch matches HKDF-Expand(prk=master_key)" {
    const vectors = @import("test_vectors.zig");
    var mk: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&mk, vectors.master_key_hex);
    var k = stretchMasterKey(&mk);
    defer k.wipe();
    var want_enc: [32]u8 = undefined;
    var want_mac: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want_enc, vectors.stretched_enc_hex);
    _ = try std.fmt.hexToBytes(&want_mac, vectors.stretched_mac_hex);
    try testing.expectEqualSlices(u8, &want_enc, &k.enc);
    try testing.expectEqualSlices(u8, &want_mac, &k.mac);
}

test "pbkdf2 master key and auth hash" {
    const vectors = @import("test_vectors.zig");
    const mk = try deriveMasterKey(testing.io, vectors.password, vectors.email_normalized, .{ .pbkdf2 = .{ .iterations = vectors.pbkdf2_iterations } });
    var want: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want, vectors.master_key_hex);
    try testing.expectEqualSlices(u8, &want, &mk);
    const h = masterPasswordHash(&mk, vectors.password);
    var buf: [44]u8 = undefined;
    try testing.expectEqualStrings(vectors.auth_hash_b64, b64.Encoder.encode(&buf, &h));
}

test "argon2id master key" {
    const vectors = @import("test_vectors.zig");
    const mk = try deriveMasterKey(testing.io, vectors.password, vectors.email_normalized, .{ .argon2id = .{ .iterations = 3, .memory_mib = 16, .parallelism = 2 } });
    var want: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want, vectors.argon2_master_key_hex);
    try testing.expectEqualSlices(u8, &want, &mk);
}

test "decrypt type 2 vector and reject tampering" {
    const vectors = @import("test_vectors.zig");
    var raw: [64]u8 = undefined;
    _ = try std.fmt.hexToBytes(&raw, vectors.sym_key_hex);
    var key = try SymmetricKey.fromBytes(&raw);
    defer key.wipe();
    for (vectors.enc_cases) |c| {
        const out = try decryptStr(testing.allocator, &key, c.enc);
        defer testing.allocator.free(out);
        try testing.expectEqualStrings(c.plain, out);
    }
    // flip one bit of the ciphertext: the MAC must fail, not the padding
    var tampered: [vectors.enc_cases[0].enc.len]u8 = vectors.enc_cases[0].enc[0..vectors.enc_cases[0].enc.len].*;
    const bar = std.mem.indexOfScalar(u8, &tampered, '|').?;
    tampered[bar + 2] = if (tampered[bar + 2] == 'A') 'B' else 'A';
    try testing.expectError(error.MacMismatch, decryptStr(testing.allocator, &key, &tampered));
}

test "encrypt round trip and fixed-iv vector" {
    const vectors = @import("test_vectors.zig");
    var raw: [64]u8 = undefined;
    _ = try std.fmt.hexToBytes(&raw, vectors.sym_key_hex);
    var key = try SymmetricKey.fromBytes(&raw);
    defer key.wipe();
    var iv: [16]u8 = undefined;
    _ = try std.fmt.hexToBytes(&iv, vectors.fixed_iv_hex);
    const enc = try encryptWithIv(testing.allocator, &key, vectors.enc_cases[1].plain, iv);
    defer testing.allocator.free(enc);
    try testing.expectEqualStrings(vectors.fixed_iv_enc, enc);
    for ([_][]const u8{ "", "a", "0123456789abcdef", "0123456789abcdef0", "ünïcødé ✓" }) |p| {
        const e = try encrypt(testing.allocator, &key, p);
        defer testing.allocator.free(e);
        const d = try decryptStr(testing.allocator, &key, e);
        defer testing.allocator.free(d);
        try testing.expectEqualStrings(p, d);
    }
}

test "protected user key unwrap" {
    const vectors = @import("test_vectors.zig");
    var mk: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&mk, vectors.master_key_hex);
    var uk = try unwrapUserKey(testing.allocator, &mk, vectors.protected_user_key);
    defer uk.wipe();
    var raw: [64]u8 = undefined;
    _ = try std.fmt.hexToBytes(&raw, vectors.sym_key_hex);
    var got: [64]u8 = undefined;
    uk.toBytes(&got);
    try testing.expectEqualSlices(u8, &raw, &got);
}

test "enc string parsing" {
    try testing.expectError(error.InvalidEncString, EncString.parse("2.abc|def"));
    try testing.expectError(error.UnsupportedEncType, EncString.parse("7.abc"));
    try testing.expectError(error.InvalidEncString, EncString.parse("x.abc|d|e"));
    const e = try EncString.parse("4.Zm9v");
    try testing.expect(e.isRsa());
    try testing.expectEqualStrings("Zm9v", e.data);
}

test "kdf bounds" {
    try testing.expectError(error.WeakKdf, (Kdf{ .pbkdf2 = .{ .iterations = 4999 } }).validate());
    try testing.expectError(error.WeakKdf, (Kdf{ .argon2id = .{ .iterations = 3, .memory_mib = 8, .parallelism = 4 } }).validate());
    try (Kdf{ .pbkdf2 = .{ .iterations = 600000 } }).validate();
}

test "email normalization" {
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("a.b@example.com", normalizeEmailAscii(&buf, "  A.B@Example.COM\n").?);
    try testing.expect(normalizeEmailAscii(&buf, "Ä@example.com") == null);
}
