//! Touch ID unlock. The vault's user key is wrapped for a P-256 key that
//! lives in the Secure Enclave and answers only after Touch ID with the
//! fingerprints enrolled when it was made (src/platform/touchid.swift).
//!
//! Enrolling: an ephemeral P-256 key here, ECDH with the enclave key's
//! public half, HKDF-SHA256 bound to the account (user id and server) gives
//! a 64-byte key that wraps the user key as an EncString. touchid.json keeps
//! the enclave's key blob (opaque, usable only by this Mac's enclave), the
//! ephemeral public key and the wrapped user key; the ephemeral private key
//! is wiped at once.
//!
//! Unlocking: the enclave does the ECDH with the stored ephemeral public key
//! after Touch ID; the same HKDF unwraps the user key, which must then open
//! the account's refresh token (its MAC), as the master password must.
//! Anything that does not fit (other fingerprints, a key rotated on the
//! server, a damaged file) deletes the file: the master password unlocks.
const std = @import("std");
const secure = @import("secure.zig");
const crypto = @import("crypto.zig");
const jsonx = @import("jsonx.zig");
const Session = @import("session.zig").Session;

const P256 = std.crypto.ecc.P256;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
pub const file = "touchid.json";
const salt = "bwcui touch id v1";

/// What the platform gives: the Secure Enclave operations (the GUI sets it;
/// the CLI has none).
pub const Enclave = struct {
    /// A new enclave key: writes its blob to `blob` (returns its length) and
    /// its public key (X9.63, 65 bytes) to `pub_key`.
    enroll: *const fn (blob: []u8, pub_key: *[65]u8) error{EnclaveFailed}!usize,
    /// ECDH of the enclave key in `blob` with `peer`, after Touch ID with
    /// `reason` in the prompt: the 32-byte shared secret.
    agree: *const fn (blob: []const u8, peer: *const [65]u8, reason: [*:0]const u8, out: *[32]u8) AgreeError!void,
};

pub const AgreeError = error{
    /// the user canceled the prompt or chose the password
    TouchIdCanceled,
    /// too many failed attempts: Touch ID needs the Mac's password first
    TouchIdLockout,
    /// the enclave key is unusable (fingerprints changed, another Mac)
    TouchIdInvalid,
    TouchIdFailed,
};

pub fn enrolled(s: *Session) bool {
    const d = (s.store.read(s.gpa, file) catch return false) orelse return false;
    s.gpa.free(d);
    return true;
}

pub fn forget(s: *Session) void {
    s.store.delete(file);
}

/// The wrapping key for this account from the ECDH secret.
fn wrapKey(shared: *const [32]u8, user_id: []const u8, server: []const u8) crypto.SymmetricKey {
    const prk = HkdfSha256.extract(salt, shared);
    var info_buf: [512]u8 = undefined;
    const info = std.fmt.bufPrint(&info_buf, "user:{s}\x00server:{s}", .{ user_id[0..@min(user_id.len, 200)], server[0..@min(server.len, 280)] }) catch unreachable;
    var okm: [64]u8 = undefined;
    defer secure.zero(&okm);
    HkdfSha256.expand(&okm, info, prk);
    var p = prk;
    secure.zero(&p);
    return crypto.SymmetricKey.fromBytes(&okm) catch unreachable;
}

/// Turn Touch ID unlock on for the unlocked account (replaces an earlier
/// enrollment). Asks for no Touch ID itself: the caller checks it with
/// `unlockKey` right after, so a key that cannot be used is never kept.
pub fn enroll(s: *Session, enclave: Enclave) !void {
    const acct = s.account orelse return error.NoAccount;
    const user_key = &(s.user_key orelse return error.Locked);
    var blob: [1024]u8 = undefined;
    var se_pub: [65]u8 = undefined;
    const blob_len = try enclave.enroll(&blob, &se_pub);

    // the ephemeral key: lives only for this function
    var seed: [32]u8 = undefined;
    defer secure.zero(&seed);
    var scalar: [32]u8 = undefined;
    defer secure.zero(&scalar);
    while (true) {
        s.io.random(&seed);
        scalar = P256.scalar.reduce48(seed ++ @as([16]u8, @splat(0)), .big);
        if (!std.mem.allEqual(u8, &scalar, 0)) break;
    }
    const eph_pub = (P256.basePoint.mul(scalar, .big) catch return error.EnclaveFailed).toUncompressedSec1();
    const peer = P256.fromSec1(&se_pub) catch return error.EnclaveFailed;
    const point = peer.mul(scalar, .big) catch return error.EnclaveFailed;
    var shared = point.affineCoordinates().x.toBytes(.big);
    defer secure.zero(&shared);
    var wk = wrapKey(&shared, acct.user_id, acct.server);
    defer wk.wipe();

    var raw: [64]u8 = undefined;
    defer secure.zero(&raw);
    user_key.toBytes(&raw);
    const wrapped = try crypto.encrypt(s.gpa, &wk, &raw);
    defer s.gpa.free(wrapped);

    const b64 = std.base64.standard.Encoder;
    var blob_b64: [1400]u8 = undefined;
    var pub_b64: [100]u8 = undefined;
    const body = try std.json.Stringify.valueAlloc(s.gpa, .{
        .version = 1,
        .userId = acct.user_id,
        .blob = b64.encode(&blob_b64, blob[0..blob_len]),
        .ephemeral = b64.encode(&pub_b64, &eph_pub),
        .wrapped = wrapped,
    }, .{});
    defer s.gpa.free(body);
    try s.store.write(file, body);
}

/// The user key from the enrollment, after Touch ID. error.TouchIdInvalid
/// (and the file deleted) when it does not open this account.
pub fn unlockKey(s: *Session, enclave: Enclave, reason: [*:0]const u8) !crypto.SymmetricKey {
    const acct = s.account orelse return error.NoAccount;
    const data = (try s.store.read(s.gpa, file)) orelse return error.NotEnrolled;
    defer s.gpa.free(data);
    const p = std.json.parseFromSlice(std.json.Value, s.gpa, data, .{}) catch return invalid(s);
    defer p.deinit();
    const v = p.value;
    if ((jsonx.int(v, "version") orelse 0) != 1) return invalid(s);
    if (!std.mem.eql(u8, jsonx.str(v, "userId") orelse "", acct.user_id)) return invalid(s);
    const d = std.base64.standard.Decoder;
    var blob: [1024]u8 = undefined;
    const blob_s = jsonx.str(v, "blob") orelse return invalid(s);
    const blob_len = d.calcSizeForSlice(blob_s) catch return invalid(s);
    if (blob_len > blob.len) return invalid(s);
    d.decode(blob[0..blob_len], blob_s) catch return invalid(s);
    var eph: [65]u8 = undefined;
    const eph_s = jsonx.str(v, "ephemeral") orelse return invalid(s);
    if ((d.calcSizeForSlice(eph_s) catch 0) != 65) return invalid(s);
    d.decode(&eph, eph_s) catch return invalid(s);
    const wrapped = jsonx.str(v, "wrapped") orelse return invalid(s);

    var shared: [32]u8 = undefined;
    defer secure.zero(&shared);
    enclave.agree(blob[0..blob_len], &eph, reason, &shared) catch |e| switch (e) {
        error.TouchIdInvalid => return invalid(s),
        else => return e,
    };
    var wk = wrapKey(&shared, acct.user_id, acct.server);
    defer wk.wipe();
    const raw = crypto.decryptStr(s.gpa, &wk, wrapped) catch return invalid(s);
    defer secure.free(s.gpa, raw);
    var key = crypto.SymmetricKey.fromBytes(raw) catch return invalid(s);
    errdefer key.wipe();
    // the key must open this account as the master password's would
    const rt = crypto.decryptStr(s.gpa, &key, acct.refresh_token_enc) catch return invalid(s);
    secure.free(s.gpa, rt);
    return key;
}

fn invalid(s: *Session) error{TouchIdInvalid} {
    forget(s);
    return error.TouchIdInvalid;
}

test "wrapKey binds the account" {
    var shared: [32]u8 = @splat(7);
    const a = wrapKey(&shared, "u1", "https://a");
    const b = wrapKey(&shared, "u2", "https://a");
    const c = wrapKey(&shared, "u1", "https://b");
    try std.testing.expect(!std.mem.eql(u8, &a.enc, &b.enc));
    try std.testing.expect(!std.mem.eql(u8, &a.enc, &c.enc));
    try std.testing.expect(a.has_mac);
}

test "ECDH here matches the enclave's (x coordinate, as CryptoKit)" {
    // both sides in software: k1*P2 == k2*P1
    var k1: [32]u8 = @splat(0);
    k1[31] = 3;
    var k2: [32]u8 = @splat(0);
    k2[31] = 5;
    const p1 = try P256.basePoint.mul(k1, .big);
    const p2 = try P256.basePoint.mul(k2, .big);
    const s1 = (try p2.mul(k1, .big)).affineCoordinates().x.toBytes(.big);
    const s2 = (try P256.fromSec1(&p1.toUncompressedSec1())).mul(k2, .big) catch unreachable;
    try std.testing.expectEqualSlices(u8, &s1, &s2.affineCoordinates().x.toBytes(.big));
}
