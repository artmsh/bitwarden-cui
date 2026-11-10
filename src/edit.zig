//! Building create/update request bodies.
//!
//! Updates start from the cipher as the server returns it right now
//! (GET /api/ciphers/{id}), copy every request field, and replace only what
//! the editor owns. Sub-objects (login, card, identity, sshKey, secureNote)
//! are copied whole first, so data this client does not edit — passkeys
//! (fido2Credentials), autofillOnPageLoad, SSH key material — survives a save.
//! Password history follows the official clients: a changed login password or
//! a changed/removed hidden field is pushed to the front, five entries max.
const std = @import("std");
const secure = @import("secure.zig");
const crypto = @import("crypto.zig");
const jsonx = @import("jsonx.zig");
const vault = @import("vault.zig");
const Value = std.json.Value;
const FieldKind = vault.FieldKind;

pub const UriDraft = struct { uri: []const u8, match: ?u8 = null };
pub const CustomDraft = struct {
    name: []const u8,
    value: []const u8,
    type: vault.CustomFieldType = .text,
    linked_id: ?u32 = null,
};

pub const Draft = struct {
    kind: vault.CipherType,
    name: []const u8,
    notes: []const u8 = "",
    folder_id: ?[]const u8 = null,
    favorite: bool = false,
    reprompt: bool = false,
    values: [@typeInfo(FieldKind).@"enum".field_names.len]?[]const u8 = @splat(null),
    uris: []const UriDraft = &.{},
    custom: []const CustomDraft = &.{},

    pub fn set(self: *Draft, k: FieldKind, v: []const u8) void {
        self.values[@intFromEnum(k)] = v;
    }

    pub fn get(self: *const Draft, k: FieldKind) []const u8 {
        return self.values[@intFromEnum(k)] orelse "";
    }
};

pub const Error = error{ BadCipher, TypeChange, MissingKey } || crypto.Error || std.mem.Allocator.Error;

/// ISO-8601 UTC with milliseconds, as the server writes dates.
pub fn isoNow(buf: *[24]u8, unix_ms: i64) []const u8 {
    const secs: u64 = @intCast(@divFloor(unix_ms, 1000));
    const ms: u64 = @intCast(@mod(unix_ms, 1000));
    const es = std.time.epoch.EpochSeconds{ .secs = secs };
    const day = es.getEpochDay().calculateYearDay();
    const md = day.calculateMonthDay();
    const ds = es.getDaySeconds();
    return std.fmt.bufPrint(buf, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}.{d:0>3}Z", .{
        day.year, md.month.numeric(), md.day_index + 1, ds.getHoursIntoDay(), ds.getMinutesIntoHour(), ds.getSecondsIntoMinute(), ms,
    }) catch unreachable;
}

const Builder = struct {
    a: std.mem.Allocator, // arena for the request tree
    key: *const crypto.SymmetricKey,

    fn enc(self: *Builder, plain: []const u8) Error!Value {
        if (plain.len == 0) return .null;
        return .{ .string = try crypto.encrypt(self.a, self.key, plain) };
    }

    fn uriChecksum(self: *Builder, uri: []const u8) Error!Value {
        var h: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(uri, &h, .{});
        var b: [44]u8 = undefined;
        const s = std.base64.standard.Encoder.encode(&b, &h);
        return .{ .string = try crypto.encrypt(self.a, self.key, s) };
    }

    fn object(self: *Builder) std.json.ObjectMap {
        _ = self;
        return .empty;
    }
};

fn subObjectName(kind: vault.CipherType) ?[]const u8 {
    return switch (kind) {
        .login => "login",
        .card => "card",
        .identity => "identity",
        .ssh_key => "sshKey",
        .secure_note => "secureNote",
        else => null,
    };
}

/// Fill the type-specific sub-object (starting from `base`, which may hold
/// fields we do not edit) from the draft.
fn fillSubObject(b: *Builder, d: *const Draft, base: ?Value, password_revision: ?Value) Error!?Value {
    const name = subObjectName(d.kind) orelse return null;
    var obj = b.object();
    if (base) |bv| if (bv == .object) {
        var it = bv.object.iterator();
        while (it.next()) |e| try obj.put(b.a, e.key_ptr.*, e.value_ptr.*);
    };
    if (d.kind == .secure_note) {
        if (jsonx.keyName(&obj, "type") == null) try obj.put(b.a, "type", .{ .integer = 0 });
        return .{ .object = obj };
    }
    for (FieldKind.forType(d.kind)) |fk| {
        // SSH keys are generated/imported elsewhere; the editor never rewrites them
        if (d.kind == .ssh_key) break;
        try jsonx.put(&obj, b.a, fk.info().key, try b.enc(d.get(fk)));
    }
    if (d.kind == .login) {
        var uris = std.json.Array.init(b.a);
        for (d.uris) |u| {
            if (u.uri.len == 0) continue;
            var uo = b.object();
            try uo.put(b.a, "uri", try b.enc(u.uri));
            try uo.put(b.a, "uriChecksum", try b.uriChecksum(u.uri));
            try uo.put(b.a, "match", if (u.match) |m| .{ .integer = m } else .null);
            try uris.append(.{ .object = uo });
        }
        try jsonx.put(&obj, b.a, "uris", if (uris.items.len > 0) .{ .array = uris } else .null);
        if (password_revision) |pr| try jsonx.put(&obj, b.a, "passwordRevisionDate", pr);
    }
    _ = name;
    return .{ .object = obj };
}

fn fillFields(b: *Builder, d: *const Draft) Error!Value {
    if (d.custom.len == 0) return .null;
    var arr = std.json.Array.init(b.a);
    for (d.custom) |f| {
        var fo = b.object();
        try fo.put(b.a, "type", .{ .integer = @intFromEnum(f.type) });
        try fo.put(b.a, "name", try b.enc(f.name));
        try fo.put(b.a, "value", try b.enc(f.value));
        try fo.put(b.a, "linkedId", if (f.linked_id) |l| .{ .integer = l } else .null);
        try arr.append(.{ .object = fo });
    }
    return .{ .array = arr };
}

/// Body for POST /api/ciphers. A fresh item key is generated and wrapped
/// with `owner_key` (the user key, or the organization key). `user_id` goes
/// into `encryptedFor`, which current clients always send: Vaultwarden
/// 1.37 rejects a cipher without it (422), the official server checks it
/// against the caller when present.
pub fn createBody(arena: std.mem.Allocator, owner_key: *const crypto.SymmetricKey, d: *const Draft, organization_id: ?[]const u8, collection_ids: []const []const u8, user_id: []const u8) Error![]u8 {
    var raw: [64]u8 = undefined;
    crypto.randomBytes(&raw);
    defer secure.zero(&raw);
    var item_key = try crypto.SymmetricKey.fromBytes(&raw);
    defer item_key.wipe();
    var b: Builder = .{ .a = arena, .key = &item_key };

    var cipher = b.object();
    try cipher.put(b.a, "type", .{ .integer = @intFromEnum(d.kind) });
    try cipher.put(b.a, "organizationId", if (organization_id) |o| .{ .string = o } else .null);
    try cipher.put(b.a, "folderId", if (d.folder_id) |f| .{ .string = f } else .null);
    try cipher.put(b.a, "favorite", .{ .bool = d.favorite });
    try cipher.put(b.a, "reprompt", .{ .integer = @intFromBool(d.reprompt) });
    try cipher.put(b.a, "key", .{ .string = try crypto.encrypt(arena, owner_key, &raw) });
    try cipher.put(b.a, "name", try b.enc(d.name));
    try cipher.put(b.a, "notes", try b.enc(d.notes));
    if (try fillSubObject(&b, d, null, null)) |sub| try cipher.put(b.a, subObjectName(d.kind).?, sub);
    try cipher.put(b.a, "fields", try fillFields(&b, d));
    try cipher.put(b.a, "passwordHistory", .null);
    try cipher.put(b.a, "encryptedFor", .{ .string = user_id });

    if (organization_id != null) {
        // org items go through /api/ciphers/create with their collections
        var cols = std.json.Array.init(arena);
        for (collection_ids) |c| try cols.append(.{ .string = c });
        var wrap = b.object();
        try wrap.put(b.a, "cipher", .{ .object = cipher });
        try wrap.put(b.a, "collectionIds", .{ .array = cols });
        return std.json.Stringify.valueAlloc(arena, Value{ .object = wrap }, .{});
    }
    return std.json.Stringify.valueAlloc(arena, Value{ .object = cipher }, .{});
}

/// Keys of the update request copied from the current server cipher.
const request_keys = [_][]const u8{ "type", "organizationId", "folderId", "favorite", "reprompt", "key", "name", "notes", "login", "card", "identity", "secureNote", "sshKey", "fields", "passwordHistory" };

/// Body for PUT /api/ciphers/{id}. `current` is the server's cipher JSON;
/// `key` decrypts its fields (item key, or org/user key).
pub fn updateBody(arena: std.mem.Allocator, gpa: std.mem.Allocator, key: *const crypto.SymmetricKey, current: Value, d: *const Draft, unix_ms: i64, user_id: []const u8) Error![]u8 {
    if (current != .object) return error.BadCipher;
    const cur_type = jsonx.int(current, "type") orelse return error.BadCipher;
    if (cur_type != @intFromEnum(d.kind)) return error.TypeChange;
    var b: Builder = .{ .a = arena, .key = key };
    var now_buf: [24]u8 = undefined;
    const now = try arena.dupe(u8, isoNow(&now_buf, unix_ms));

    var cipher = b.object();
    for (request_keys) |k| {
        if (jsonx.get(current, k)) |v| try cipher.put(b.a, k, v);
    }
    try cipher.put(b.a, "folderId", if (d.folder_id) |f| .{ .string = f } else .null);
    try cipher.put(b.a, "favorite", .{ .bool = d.favorite });
    try cipher.put(b.a, "reprompt", .{ .integer = @intFromBool(d.reprompt) });
    try cipher.put(b.a, "name", try b.enc(d.name));
    try cipher.put(b.a, "notes", try b.enc(d.notes));

    // ---- password history (newest first, max 5) ----
    var history = std.json.Array.init(arena);
    var pw_revision: ?Value = null;
    const old_login = jsonx.object(current, "login");
    if (d.kind == .login) {
        if (old_login) |ol| pw_revision = jsonx.get(ol, "passwordRevisionDate");
        const old_pw_enc = if (old_login) |ol| jsonx.strNonEmpty(ol, "password") else null;
        if (old_pw_enc) |pe| {
            const old_pw = try crypto.decryptStr(gpa, key, pe);
            defer secure.free(gpa, old_pw);
            if (old_pw.len > 0 and !std.mem.eql(u8, old_pw, d.get(.password))) {
                var h = b.object();
                try h.put(b.a, "password", .{ .string = try arena.dupe(u8, pe) });
                try h.put(b.a, "lastUsedDate", .{ .string = now });
                try history.append(.{ .object = h });
                pw_revision = .{ .string = now };
            }
        }
    }
    // hidden custom fields that changed or disappeared
    for (jsonx.array(current, "fields")) |f| {
        if ((jsonx.int(f, "type") orelse 0) != @intFromEnum(vault.CustomFieldType.hidden)) continue;
        const ne = jsonx.strNonEmpty(f, "name") orelse continue;
        const ve = jsonx.strNonEmpty(f, "value") orelse continue;
        const fname = try crypto.decryptStr(gpa, key, ne);
        defer secure.free(gpa, fname);
        const fval = try crypto.decryptStr(gpa, key, ve);
        defer secure.free(gpa, fval);
        if (fname.len == 0 or fval.len == 0) continue;
        var kept = false;
        for (d.custom) |nf| {
            if (nf.type == .hidden and std.mem.eql(u8, nf.name, fname)) {
                kept = std.mem.eql(u8, nf.value, fval);
                break;
            }
        }
        if (!kept) {
            const entry = try std.fmt.allocPrint(gpa, "{s}: {s}", .{ fname, fval });
            defer secure.free(gpa, entry);
            var h = b.object();
            try h.put(b.a, "password", try b.enc(entry));
            try h.put(b.a, "lastUsedDate", .{ .string = now });
            try history.append(.{ .object = h });
        }
    }
    for (jsonx.array(current, "passwordHistory")) |h| try history.append(h);
    if (history.items.len > 5) history.shrinkRetainingCapacity(5);
    try cipher.put(b.a, "passwordHistory", if (history.items.len > 0) .{ .array = history } else .null);

    if (subObjectName(d.kind)) |sub_name| {
        const base = jsonx.object(current, sub_name);
        if (try fillSubObject(&b, d, base, pw_revision)) |sub| try cipher.put(b.a, sub_name, sub);
    }
    try cipher.put(b.a, "fields", try fillFields(&b, d));
    try cipher.put(b.a, "lastKnownRevisionDate", jsonx.get(current, "revisionDate") orelse .null);
    try cipher.put(b.a, "encryptedFor", .{ .string = user_id });
    return std.json.Stringify.valueAlloc(arena, Value{ .object = cipher }, .{});
}

test "iso date" {
    var buf: [24]u8 = undefined;
    try std.testing.expectEqualStrings("2026-11-10T10:00:00.123Z", isoNow(&buf, 1794304800123));
    try std.testing.expectEqualStrings("1970-01-01T00:00:00.000Z", isoNow(&buf, 0));
}

test "cipher writes carry encryptedFor" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var raw: [64]u8 = @splat(7);
    var key = try crypto.SymmetricKey.fromBytes(&raw);
    defer key.wipe();
    var d: Draft = .{ .kind = .secure_note, .name = "n" };
    const uid = "3c2f0d1e-0000-4000-8000-000000000001";

    const personal = try std.json.parseFromSliceLeaky(Value, a, try createBody(a, &key, &d, null, &.{}, uid), .{});
    try std.testing.expectEqualStrings(uid, jsonx.str(personal, "encryptedFor").?);

    const org = try std.json.parseFromSliceLeaky(Value, a, try createBody(a, &key, &d, "org-1", &.{"col-1"}, uid), .{});
    try std.testing.expectEqualStrings(uid, jsonx.str(jsonx.get(org, "cipher").?, "encryptedFor").?);

    const current = try std.json.parseFromSliceLeaky(Value, a, "{\"type\":2,\"name\":\"x\",\"revisionDate\":\"2026-01-01T00:00:00.000Z\",\"secureNote\":{\"type\":0}}", .{});
    d.name = "renamed";
    const upd = try std.json.parseFromSliceLeaky(Value, a, try updateBody(a, std.testing.allocator, &key, current, &d, 0, uid), .{});
    try std.testing.expectEqualStrings(uid, jsonx.str(upd, "encryptedFor").?);
}
