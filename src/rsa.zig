//! RSA-OAEP decryption for Bitwarden's asymmetric EncStrings (organization
//! keys are wrapped with the user's public key).
//!
//! The user's private key is PKCS#8 DER (encrypted with the user key in
//! profile.privateKey). Decryption is m = c^d mod n with std.crypto.ff's
//! constant-time exponentiation; OAEP decoding follows RFC 8017 §7.1.2 and
//! checks every condition without early exit.
const std = @import("std");
const secure = @import("secure.zig");
const crypto = @import("crypto.zig");

const M = std.crypto.ff.Modulus(4096);

pub const Error = error{ InvalidPrivateKey, DecryptionFailed, UnsupportedEncType } || std.mem.Allocator.Error;

pub const PrivateKey = struct {
    /// Big-endian bytes, owned (wiping allocator).
    n: []u8,
    d: []u8,
    gpa: std.mem.Allocator,

    pub fn deinit(self: *PrivateKey) void {
        secure.free(self.gpa, self.n);
        secure.free(self.gpa, self.d);
        self.* = undefined;
    }

    /// Modulus length in bytes (k in RFC 8017).
    pub fn size(self: *const PrivateKey) usize {
        return self.n.len;
    }
};

const Der = struct {
    buf: []const u8,
    pos: usize = 0,

    fn next(self: *Der, want_tag: u8) Error![]const u8 {
        if (self.pos + 2 > self.buf.len) return error.InvalidPrivateKey;
        const tag = self.buf[self.pos];
        if (tag != want_tag) return error.InvalidPrivateKey;
        var len: usize = self.buf[self.pos + 1];
        var p = self.pos + 2;
        if (len & 0x80 != 0) {
            const nb = len & 0x7f;
            if (nb == 0 or nb > 4 or p + nb > self.buf.len) return error.InvalidPrivateKey;
            len = 0;
            for (self.buf[p..][0..nb]) |b| len = (len << 8) | b;
            p += nb;
        }
        if (p + len > self.buf.len) return error.InvalidPrivateKey;
        self.pos = p + len;
        return self.buf[p..][0..len];
    }

    fn peekTag(self: *const Der) ?u8 {
        return if (self.pos < self.buf.len) self.buf[self.pos] else null;
    }
};

fn stripInt(i: []const u8) []const u8 {
    var s = i;
    while (s.len > 1 and s[0] == 0) s = s[1..];
    return s;
}

/// Parse PKCS#8 PrivateKeyInfo (or a bare PKCS#1 RSAPrivateKey).
pub fn parsePrivateKey(gpa: std.mem.Allocator, der: []const u8) Error!PrivateKey {
    var outer = Der{ .buf = der };
    const top = try outer.next(0x30);
    var seq = Der{ .buf = top };
    _ = try seq.next(0x02); // version
    var rsa_seq: []const u8 = undefined;
    if (seq.peekTag() == 0x30) {
        // PKCS#8: AlgorithmIdentifier, then the RSAPrivateKey in an OCTET STRING
        const alg = try seq.next(0x30);
        var a = Der{ .buf = alg };
        const oid = try a.next(0x06);
        const rsa_oid = [_]u8{ 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01 };
        if (!std.mem.eql(u8, oid, &rsa_oid)) return error.InvalidPrivateKey;
        const octets = try seq.next(0x04);
        var inner = Der{ .buf = octets };
        rsa_seq = try inner.next(0x30);
    } else {
        rsa_seq = top;
    }
    var r = Der{ .buf = rsa_seq };
    _ = try r.next(0x02); // version
    const n = stripInt(try r.next(0x02));
    _ = try r.next(0x02); // e
    const d = stripInt(try r.next(0x02));
    if (n.len < 128 or n.len > 512 or d.len == 0 or d.len > n.len) return error.InvalidPrivateKey;
    if (n[n.len - 1] & 1 == 0) return error.InvalidPrivateKey;
    const n_owned = try gpa.dupe(u8, n);
    errdefer secure.free(gpa, n_owned);
    const d_owned = try gpa.dupe(u8, d);
    return .{ .n = n_owned, .d = d_owned, .gpa = gpa };
}

const Hash = enum { sha1, sha256 };

fn hashLen(h: Hash) usize {
    return switch (h) {
        .sha1 => 20,
        .sha256 => 32,
    };
}

fn digest(h: Hash, parts: []const []const u8, out: []u8) void {
    switch (h) {
        .sha1 => {
            var s = std.crypto.hash.Sha1.init(.{});
            for (parts) |p| s.update(p);
            s.final(out[0..20]);
        },
        .sha256 => {
            var s = std.crypto.hash.sha2.Sha256.init(.{});
            for (parts) |p| s.update(p);
            s.final(out[0..32]);
        },
    }
}

/// out ^= MGF1(seed, out.len)
fn mgf1Xor(h: Hash, seed: []const u8, out: []u8) void {
    var counter: u32 = 0;
    var off: usize = 0;
    var block: [32]u8 = undefined;
    while (off < out.len) : (counter += 1) {
        var c: [4]u8 = undefined;
        std.mem.writeInt(u32, &c, counter, .big);
        digest(h, &.{ seed, &c }, &block);
        const take = @min(hashLen(h), out.len - off);
        for (0..take) |i| out[off + i] ^= block[i];
        off += take;
    }
    secure.zero(&block);
}

/// RSA-OAEP decrypt (empty label). Result allocated with `gpa`.
pub fn decryptOaep(gpa: std.mem.Allocator, key: *const PrivateKey, ciphertext: []const u8, h: Hash) Error![]u8 {
    const k = key.size();
    const hl = hashLen(h);
    if (ciphertext.len != k or k < 2 * hl + 2) return error.DecryptionFailed;

    const em = try gpa.alloc(u8, k);
    defer secure.free(gpa, em);
    {
        const m = M.fromBytes(key.n, .big) catch return error.InvalidPrivateKey;
        const c = M.Fe.fromBytes(m, ciphertext, .big) catch return error.DecryptionFailed;
        const p = m.powWithEncodedExponent(c, key.d, .big) catch return error.DecryptionFailed;
        p.toBytes(em, .big) catch return error.DecryptionFailed;
    }

    const masked_seed = em[1..][0..hl];
    const db = em[1 + hl ..];
    mgf1Xor(h, db, masked_seed); // seed
    mgf1Xor(h, masked_seed, db); // DB

    var lhash: [32]u8 = undefined;
    digest(h, &.{""}, &lhash);

    // constant-time checks: Y == 0, lHash matches, PS is zeros then 0x01
    var bad: u8 = em[0];
    for (0..hl) |i| bad |= db[i] ^ lhash[i];
    var found: u8 = 0; // becomes 1 at the 0x01 separator
    var msg_start: usize = 0;
    for (db[hl..], 0..) |b, i| {
        const is_one: u8 = @intFromBool(b == 1);
        const is_zero: u8 = @intFromBool(b == 0);
        const first_one = is_one & ~found & 1;
        // remember the index without branching on secret data
        msg_start |= (i + 1) & (0 -% @as(usize, first_one));
        // before the separator only zeros are allowed
        bad |= (~found & 1) & ~(is_zero | is_one) & 1;
        found |= is_one;
    }
    bad |= ~found & 1;
    if (bad != 0) return error.DecryptionFailed;
    const msg = db[hl + msg_start ..];
    return gpa.dupe(u8, msg);
}

/// Decrypt an RSA EncString (types 3, 4, 5, 6).
pub fn decryptEncString(gpa: std.mem.Allocator, key: *const PrivateKey, enc: crypto.EncString) (Error || error{InvalidEncString})![]u8 {
    const h: Hash = switch (enc.enc_type) {
        .rsa2048_oaep_sha1_b64, .rsa2048_oaep_sha1_hmac_sha256_b64 => .sha1,
        .rsa2048_oaep_sha256_b64, .rsa2048_oaep_sha256_hmac_sha256_b64 => .sha256,
        else => return error.UnsupportedEncType,
    };
    const ct = crypto.b64DecodeAlloc(gpa, enc.data) catch |e| switch (e) {
        error.InvalidBase64 => return error.InvalidEncString,
        else => |x| return x,
    };
    defer gpa.free(ct);
    return decryptOaep(gpa, key, ct, h);
}

test "rsa-oaep vectors from pyca/cryptography" {
    const testing = std.testing;
    const v = @import("test_vectors.zig");
    const gpa = testing.allocator;
    var raw: [64]u8 = undefined;
    _ = try std.fmt.hexToBytes(&raw, v.sym_key_hex);
    var uk = try crypto.SymmetricKey.fromBytes(&raw);
    const der = try crypto.decryptStr(gpa, &uk, v.rsa_private_key_enc);
    defer gpa.free(der);
    var pk = try parsePrivateKey(gpa, der);
    defer pk.deinit();
    var want: [64]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want, v.org_key_hex);
    for ([_][]const u8{ v.org_key_type4, v.org_key_type6 }) |s| {
        const out = try decryptEncString(gpa, &pk, try crypto.EncString.parse(s));
        defer gpa.free(out);
        try testing.expectEqualSlices(u8, &want, out);
    }
    const out3 = try decryptEncString(gpa, &pk, try crypto.EncString.parse(v.sha256_type3));
    defer gpa.free(out3);
    try testing.expectEqualStrings("sha256 payload", out3);
    // a corrupted ciphertext must fail cleanly
    var bad = try crypto.b64DecodeAlloc(gpa, v.org_key_type4[2..]);
    defer gpa.free(bad);
    bad[10] ^= 1;
    try testing.expectError(error.DecryptionFailed, decryptOaep(gpa, &pk, bad, .sha1));
}
