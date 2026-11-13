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
    /// the JSON said null (as `dump` writes a value hidden from the member)
    value_null: bool = false,
    type: vault.CustomFieldType = .text,
    linked_id: ?u32 = null,
};
/// `last_used` empty: the time of the create.
pub const HistoryDraft = struct { password: []const u8, last_used: []const u8 };

/// What a create or an update sets. `null` (and `folder_set == false`) means
/// "not given": a create leaves it empty, an update keeps the item's current
/// value untouched (ciphertext and all), as `bw edit item` does for keys a
/// draft leaves out. An empty string clears.
pub const Draft = struct {
    kind: vault.CipherType = .login,
    /// false: the draft named no type (an update keeps the item's)
    kind_given: bool = true,
    name: ?[]const u8 = null,
    notes: ?[]const u8 = null,
    folder_id: ?[]const u8 = null,
    folder_set: bool = false,
    favorite: ?bool = null,
    reprompt: ?bool = null,
    values: [@typeInfo(FieldKind).@"enum".field_names.len]?[]const u8 = @splat(null),
    /// the values the JSON gave as null (as `dump` writes the ones an
    /// organization hides), one bit per FieldKind
    nulls: u64 = 0,
    uris: ?[]const UriDraft = null,
    custom: ?[]const CustomDraft = null,
    /// create only: password history to store with the new item
    history: ?[]const HistoryDraft = null,
    /// update only: the revision the draft was based on; a different
    /// revision on the server means another client changed the item since
    expected_revision: ?[]const u8 = null,

    pub fn set(self: *Draft, k: FieldKind, v: []const u8) void {
        self.values[@intFromEnum(k)] = v;
    }

    pub fn get(self: *const Draft, k: FieldKind) []const u8 {
        return self.values[@intFromEnum(k)] orelse "";
    }

    pub fn has(self: *const Draft, k: FieldKind) bool {
        return self.values[@intFromEnum(k)] != null;
    }

    pub fn givenNull(self: *const Draft, k: FieldKind) bool {
        return self.nulls & (@as(u64, 1) << @intCast(@intFromEnum(k))) != 0;
    }

    /// Only the item's folder and favorite change (what a member with
    /// read-only access may change: they are the member's own).
    pub fn onlyFolderFavorite(self: *const Draft) bool {
        for (self.values) |v| if (v != null) return false;
        return self.name == null and self.notes == null and self.reprompt == null and
            self.uris == null and self.custom == null and self.history == null;
    }

    /// An update from this draft would keep every value as it is.
    pub fn changesNothing(self: *const Draft) bool {
        for (self.values) |v| if (v != null) return false;
        return self.name == null and self.notes == null and !self.folder_set and self.favorite == null and
            self.reprompt == null and self.uris == null and self.custom == null and self.history == null;
    }
};

pub const Error = error{ BadCipher, TypeChange, MissingKey, Conflict } || crypto.Error || std.mem.Allocator.Error;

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

/// Fill the type-specific sub-object, starting from `base` (the item's
/// current one on an update, which may hold fields this client does not
/// edit) and replacing what the draft gives.
fn fillSubObject(b: *Builder, d: *const Draft, base: ?Value, password_revision: ?Value) Error!?Value {
    _ = subObjectName(d.kind) orelse return null;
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
        if (d.has(fk)) {
            try jsonx.put(&obj, b.a, fk.info().key, try b.enc(d.get(fk)));
        } else if (base == null) {
            try jsonx.put(&obj, b.a, fk.info().key, .null);
        }
    }
    if (d.kind == .login) {
        if (d.uris) |du| {
            var uris = std.json.Array.init(b.a);
            for (du) |u| {
                if (u.uri.len == 0) continue;
                var uo = b.object();
                try uo.put(b.a, "uri", try b.enc(u.uri));
                try uo.put(b.a, "uriChecksum", try b.uriChecksum(u.uri));
                try uo.put(b.a, "match", if (u.match) |m| .{ .integer = m } else .null);
                try uris.append(.{ .object = uo });
            }
            try jsonx.put(&obj, b.a, "uris", if (uris.items.len > 0) .{ .array = uris } else .null);
        } else if (base == null) {
            try jsonx.put(&obj, b.a, "uris", .null);
        }
        if (password_revision) |pr| try jsonx.put(&obj, b.a, "passwordRevisionDate", pr);
    }
    return .{ .object = obj };
}

fn fillFields(b: *Builder, d: *const Draft) Error!Value {
    const cs = d.custom orelse &.{};
    if (cs.len == 0) return .null;
    var arr = std.json.Array.init(b.a);
    for (cs) |f| {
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
pub fn createBody(arena: std.mem.Allocator, owner_key: *const crypto.SymmetricKey, d: *const Draft, organization_id: ?[]const u8, collection_ids: []const []const u8, user_id: []const u8, unix_ms: i64) Error![]u8 {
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
    try cipher.put(b.a, "favorite", .{ .bool = d.favorite orelse false });
    try cipher.put(b.a, "reprompt", .{ .integer = @intFromBool(d.reprompt orelse false) });
    try cipher.put(b.a, "key", .{ .string = try crypto.encrypt(arena, owner_key, &raw) });
    try cipher.put(b.a, "name", try b.enc(d.name orelse ""));
    try cipher.put(b.a, "notes", try b.enc(d.notes orelse ""));
    if (try fillSubObject(&b, d, null, null)) |sub| try cipher.put(b.a, subObjectName(d.kind).?, sub);
    try cipher.put(b.a, "fields", try fillFields(&b, d));
    var history = std.json.Array.init(arena);
    var now_buf: [24]u8 = undefined;
    const now = try arena.dupe(u8, isoNow(&now_buf, unix_ms));
    for (d.history orelse &.{}) |h| {
        if (h.password.len == 0) continue;
        if (history.items.len == 5) break;
        var ho = b.object();
        try ho.put(b.a, "password", try b.enc(h.password));
        try ho.put(b.a, "lastUsedDate", .{ .string = if (h.last_used.len == 0) now else h.last_used });
        try history.append(.{ .object = ho });
    }
    try cipher.put(b.a, "passwordHistory", if (history.items.len > 0) .{ .array = history } else .null);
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
pub fn updateBody(arena: std.mem.Allocator, gpa: std.mem.Allocator, key: *const crypto.SymmetricKey, current: Value, d_in: *const Draft, unix_ms: i64, user_id: []const u8) Error![]u8 {
    if (current != .object) return error.BadCipher;
    const cur_type = jsonx.int(current, "type") orelse return error.BadCipher;
    if (d_in.kind_given and cur_type != @intFromEnum(d_in.kind)) return error.TypeChange;
    var dd = d_in.*;
    dd.kind = std.enums.fromInt(vault.CipherType, cur_type) orelse return error.BadCipher;
    const d = &dd;
    if (d.expected_revision) |want| {
        const have = jsonx.str(current, "revisionDate") orelse "";
        if (!sameRevision(want, have)) return error.Conflict;
    }
    var b: Builder = .{ .a = arena, .key = key };
    var now_buf: [24]u8 = undefined;
    const now = try arena.dupe(u8, isoNow(&now_buf, unix_ms));

    var cipher = b.object();
    for (request_keys) |k| {
        if (jsonx.get(current, k)) |v| try cipher.put(b.a, k, v);
    }
    if (d.folder_set) try jsonx.put(&cipher, b.a, "folderId", if (d.folder_id) |f| .{ .string = f } else .null);
    if (d.favorite) |f| try jsonx.put(&cipher, b.a, "favorite", .{ .bool = f });
    if (d.reprompt) |r| try jsonx.put(&cipher, b.a, "reprompt", .{ .integer = @intFromBool(r) });
    if (d.name) |n| try jsonx.put(&cipher, b.a, "name", try b.enc(n));
    if (d.notes) |n| try jsonx.put(&cipher, b.a, "notes", try b.enc(n));

    // ---- password history (newest first, max 5) ----
    var history = std.json.Array.init(arena);
    var pw_revision: ?Value = null;
    const old_login = jsonx.object(current, "login");
    if (d.kind == .login) {
        if (old_login) |ol| pw_revision = jsonx.get(ol, "passwordRevisionDate");
        const old_pw_enc = if (old_login) |ol| jsonx.strNonEmpty(ol, "password") else null;
        if (old_pw_enc) |pe| if (d.has(.password)) {
            const old_pw = try crypto.decryptStr(gpa, key, pe);
            defer secure.free(gpa, old_pw);
            if (old_pw.len > 0 and !std.mem.eql(u8, old_pw, d.get(.password))) {
                var h = b.object();
                try h.put(b.a, "password", .{ .string = try arena.dupe(u8, pe) });
                try h.put(b.a, "lastUsedDate", .{ .string = now });
                try history.append(.{ .object = h });
                pw_revision = .{ .string = now };
            }
        };
    }
    // hidden custom fields that changed or disappeared
    if (d.custom) |new_custom| for (jsonx.array(current, "fields")) |f| {
        if ((jsonx.int(f, "type") orelse 0) != @intFromEnum(vault.CustomFieldType.hidden)) continue;
        const ne = jsonx.strNonEmpty(f, "name") orelse continue;
        const ve = jsonx.strNonEmpty(f, "value") orelse continue;
        const fname = try crypto.decryptStr(gpa, key, ne);
        defer secure.free(gpa, fname);
        const fval = try crypto.decryptStr(gpa, key, ve);
        defer secure.free(gpa, fval);
        if (fname.len == 0 or fval.len == 0) continue;
        var kept = false;
        for (new_custom) |nf| {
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
    };
    for (jsonx.array(current, "passwordHistory")) |h| try history.append(h);
    if (history.items.len > 5) history.shrinkRetainingCapacity(5);
    try jsonx.put(&cipher, b.a, "passwordHistory", if (history.items.len > 0) .{ .array = history } else .null);

    if (subObjectName(d.kind)) |sub_name| {
        const base: Value = jsonx.object(current, sub_name) orelse .{ .object = .empty };
        if (try fillSubObject(&b, d, base, pw_revision)) |sub| try jsonx.put(&cipher, b.a, sub_name, sub);
    }
    if (d.custom != null) try jsonx.put(&cipher, b.a, "fields", try fillFields(&b, d));
    try cipher.put(b.a, "lastKnownRevisionDate", jsonx.get(current, "revisionDate") orelse .null);
    try cipher.put(b.a, "encryptedFor", .{ .string = user_id });
    return std.json.Stringify.valueAlloc(arena, Value{ .object = cipher }, .{});
}

/// Take out of `d` every value the item has already (`current` as the
/// server returns it, its values decrypted with `key`): an update then sends
/// only what changes, and a draft that changes nothing is
/// `d.changesNothing()`. The lists (websites, custom fields) count as one
/// value each.
pub fn dropUnchanged(gpa: std.mem.Allocator, key: *const crypto.SymmetricKey, current: Value, d: *Draft) Error!void {
    if (current != .object) return error.BadCipher;
    const kind = std.enums.fromInt(vault.CipherType, jsonx.int(current, "type") orelse return error.BadCipher) orelse return error.BadCipher;
    const P = struct {
        /// the plaintext of an EncString or null ("" for none)
        fn same(g: std.mem.Allocator, k: *const crypto.SymmetricKey, enc: ?Value, want: []const u8) Error!bool {
            const e: []const u8 = if (enc) |v| switch (v) {
                .string => |x| x,
                .null => "",
                else => return false,
            } else "";
            if (e.len == 0) return want.len == 0;
            const plain = try crypto.decryptStr(g, k, e);
            defer secure.free(g, plain);
            return std.mem.eql(u8, plain, want);
        }
        fn optInt(v: ?Value) ?i64 {
            const x = v orelse return null;
            return if (x == .integer) x.integer else null;
        }
    };
    // an update keeps the server's history (it adds to it itself): what
    // the JSON says of it (`dump` lists it) changes nothing
    d.history = null;
    if (d.name) |n| if (try P.same(gpa, key, jsonx.get(current, "name"), n)) {
        d.name = null;
    };
    if (d.notes) |n| if (try P.same(gpa, key, jsonx.get(current, "notes"), n)) {
        d.notes = null;
    };
    if (d.folder_set) {
        const have = jsonx.strNonEmpty(current, "folderId");
        const same = if (have) |h| (if (d.folder_id) |f| std.ascii.eqlIgnoreCase(h, f) else false) else d.folder_id == null;
        if (same) {
            d.folder_set = false;
            d.folder_id = null;
        }
    }
    if (d.favorite) |f| if ((jsonx.boolean(current, "favorite") orelse false) == f) {
        d.favorite = null;
    };
    if (d.reprompt) |r| if (((jsonx.int(current, "reprompt") orelse 0) != 0) == r) {
        d.reprompt = null;
    };
    if (subObjectName(kind)) |sub_name| {
        const sub = jsonx.object(current, sub_name);
        for (FieldKind.forType(kind)) |k| {
            const want = d.values[@intFromEnum(k)] orelse continue;
            const enc = if (sub) |o| jsonx.get(o, k.info().key) else null;
            if (try P.same(gpa, key, enc, want)) d.values[@intFromEnum(k)] = null;
        }
        if (kind == .login) if (d.uris) |uris| {
            const have = if (sub) |o| jsonx.array(o, "uris") else &.{};
            var same = have.len == uris.len;
            if (same) for (have, uris) |h, u| {
                if (!try P.same(gpa, key, jsonx.get(h, "uri"), u.uri) or
                    P.optInt(jsonx.get(h, "match")) != (if (u.match) |m| @as(i64, m) else null))
                {
                    same = false;
                    break;
                }
            };
            if (same) d.uris = null;
        };
    }
    if (d.custom) |fields| {
        const have = jsonx.array(current, "fields");
        var same = have.len == fields.len;
        if (same) for (have, fields) |h, f| {
            const t = jsonx.int(h, "type") orelse 0;
            const want_value: []const u8 = if (f.type == .linked) "" else f.value;
            if (t != @intFromEnum(f.type) or P.optInt(jsonx.get(h, "linkedId")) != (if (f.linked_id) |l| @as(i64, l) else null) or
                !try P.same(gpa, key, jsonx.get(h, "name"), f.name) or !try P.same(gpa, key, jsonx.get(h, "value"), want_value))
            {
                same = false;
                break;
            }
        };
        if (same) d.custom = null;
    }
}

// ---------------------------------------------------------------- drafts from JSON

/// Why the last `draftFromJson` returned error.BadDraft.
/// Two ISO-8601 revision dates name the same instant to the millisecond. The
/// server sends microseconds and "Z"; `bw` and other clients truncate to
/// milliseconds, and a hand-written date may say "+00:00" or another offset.
pub fn sameRevision(a: []const u8, b: []const u8) bool {
    const ma = parseIsoMs(a) orelse return false;
    const mb = parseIsoMs(b) orelse return false;
    return ma == mb;
}

/// Milliseconds since 1970 of an ISO-8601 date and time:
/// YYYY-MM-DDTHH:MM:SS, an optional fraction, then "Z" or ±HH:MM (or none,
/// read as UTC). Null for anything else.
pub fn parseIsoMs(s: []const u8) ?i64 {
    if (s.len < 19 or s[4] != '-' or s[7] != '-' or (s[10] != 'T' and s[10] != 't') or s[13] != ':' or s[16] != ':') return null;
    const D = struct {
        fn num(t: []const u8) ?u32 {
            var n: u32 = 0;
            for (t) |ch| {
                if (!std.ascii.isDigit(ch)) return null;
                n = n * 10 + (ch - '0');
            }
            return n;
        }
    };
    const year = D.num(s[0..4]) orelse return null;
    const month = D.num(s[5..7]) orelse return null;
    const day = D.num(s[8..10]) orelse return null;
    const hour = D.num(s[11..13]) orelse return null;
    const minute = D.num(s[14..16]) orelse return null;
    const second = D.num(s[17..19]) orelse return null;
    if (year < 1970 or month < 1 or month > 12 or hour > 23 or minute > 59 or second > 60) return null;
    const leap = (year % 4 == 0 and year % 100 != 0) or year % 400 == 0;
    const mdays = [_]u32{ 31, if (leap) 29 else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (day < 1 or day > mdays[month - 1]) return null;
    var i: usize = 19;
    var ms: i64 = 0;
    if (i < s.len and s[i] == '.') {
        i += 1;
        const start = i;
        while (i < s.len and std.ascii.isDigit(s[i])) : (i += 1) {
            const k = i - start;
            if (k < 3) ms += @as(i64, s[i] - '0') * std.math.pow(i64, 10, @intCast(2 - k));
        }
        if (i == start) return null;
    }
    var offset_min: i64 = 0;
    if (i < s.len) {
        const rest = s[i..];
        if (rest.len == 1 and (rest[0] == 'Z' or rest[0] == 'z')) {} else if (rest.len == 6 and (rest[0] == '+' or rest[0] == '-') and rest[3] == ':') {
            const oh = D.num(rest[1..3]) orelse return null;
            const om = D.num(rest[4..6]) orelse return null;
            if (oh > 23 or om > 59) return null;
            offset_min = @as(i64, oh) * 60 + om;
            if (rest[0] == '-') offset_min = -offset_min;
        } else return null;
    }
    var days: i64 = 0;
    var y: u32 = 1970;
    while (y < year) : (y += 1) days += if ((y % 4 == 0 and y % 100 != 0) or y % 400 == 0) 366 else 365;
    for (mdays[0 .. month - 1]) |m| days += m;
    days += day - 1;
    const secs = days * 86400 + @as(i64, hour) * 3600 + @as(i64, minute) * 60 + second - offset_min * 60;
    return secs * 1000 + ms;
}

pub var bad_draft_reason: []const u8 = "";

fn bad(reason: []const u8) error{BadDraft} {
    bad_draft_reason = reason;
    return error.BadDraft;
}

/// An integer in [min, max]; null when absent or JSON null.
fn intIn(v: Value, key: []const u8, min: i64, max: i64, reason: []const u8) error{BadDraft}!?i64 {
    const x = jsonx.get(v, key) orelse return null;
    return switch (x) {
        .null => null,
        .integer => |i| if (i < min or i > max) bad(reason) else i,
        else => bad(reason),
    };
}

/// A string; "" for JSON null; null when absent.
fn strOpt(v: Value, key: []const u8, reason: []const u8) error{BadDraft}!?[]const u8 {
    const x = jsonx.get(v, key) orelse return null;
    return switch (x) {
        .null => "",
        .string => |s| s,
        else => bad(reason),
    };
}

/// A draft from item JSON in the shape of `bw get item` (and of
/// `bwcui dump`). Only the keys present are set; a value out of range or of
/// the wrong JSON type is error.BadDraft (`bad_draft_reason` says which).
pub fn draftFromJson(a: std.mem.Allocator, j: Value) (error{BadDraft} || std.mem.Allocator.Error)!Draft {
    if (j != .object) return bad("the item must be a JSON object");
    var d: Draft = .{};
    if (try intIn(j, "type", 1, 5, "\"type\" must be 1 (login), 2 (secure note), 3 (card), 4 (identity) or 5 (SSH key)")) |t| {
        d.kind = @enumFromInt(@as(u8, @intCast(t)));
    } else d.kind_given = false;
    d.name = try strOpt(j, "name", "\"name\" must be a string");
    d.notes = try strOpt(j, "notes", "\"notes\" must be a string");
    if (jsonx.get(j, "folderId")) |f| {
        d.folder_set = true;
        d.folder_id = switch (f) {
            .null => null,
            .string => |s| if (s.len == 0) null else s,
            else => return bad("\"folderId\" must be a string or null"),
        };
    }
    if (jsonx.get(j, "favorite")) |f| d.favorite = switch (f) {
        .null => false,
        .bool => |x| x,
        else => return bad("\"favorite\" must be true or false"),
    };
    if (try intIn(j, "reprompt", 0, 1, "\"reprompt\" must be 0 or 1")) |r| d.reprompt = r == 1;

    // the type-specific parts: only the item's own; null is "none" for
    // another type's (as `bw` and `dump` write them), but not for its own
    if (d.kind_given) for ([_]vault.CipherType{ .login, .secure_note, .card, .identity, .ssh_key }) |t| {
        const key = subObjectName(t).?;
        const part = jsonx.get(j, key) orelse continue;
        if (t != d.kind) {
            if (part != .null) {
                return bad(try std.fmt.allocPrint(a, "\"{s}\" belongs to another type of item; this one is type {d} ({s})", .{ key, @intFromEnum(d.kind), d.kind.label() }));
            }
        } else if (part == .null and t != .secure_note) {
            return bad(try std.fmt.allocPrint(a, "\"{s}\": null would clear nothing; set each value to clear to null or \"\"", .{key}));
        }
    };
    for (FieldKind.forType(d.kind)) |fk| {
        const fi = fk.info();
        const obj = jsonx.get(j, fi.obj) orelse continue;
        if (obj == .null) continue;
        if (obj != .object) return bad("an item's type-specific part (login, card, identity, sshKey) must be an object");
        if (try strOpt(obj, fi.key, "the values of login, card, identity and sshKey must be strings")) |val| {
            d.set(fk, val);
            if (jsonx.get(obj, fi.key).? == .null) d.nulls |= @as(u64, 1) << @intCast(@intFromEnum(fk));
        }
    }
    if (jsonx.object(j, "login")) |l| if (jsonx.get(l, "uris")) |uv| {
        var uris: std.ArrayList(UriDraft) = .empty;
        switch (uv) {
            .null => {},
            .array => |arr| for (arr.items) |u| {
                if (u != .object) return bad("each of login.uris must be an object");
                const m = try intIn(u, "match", 0, 5, "login.uris[].match must be null or 0..5");
                try uris.append(a, .{ .uri = (try strOpt(u, "uri", "login.uris[].uri must be a string")) orelse "", .match = if (m) |x| @intCast(x) else null });
            },
            else => return bad("login.uris must be an array"),
        }
        d.uris = uris.items;
    };
    if (jsonx.get(j, "fields")) |fv| {
        var fields: std.ArrayList(CustomDraft) = .empty;
        switch (fv) {
            .null => {},
            .array => |arr| for (arr.items) |f| {
                if (f != .object) return bad("each of fields must be an object");
                const t = (try intIn(f, "type", 0, 3, "fields[].type must be 0 (text), 1 (hidden), 2 (boolean) or 3 (linked)")) orelse 0;
                const lid = try intIn(f, "linkedId", 0, std.math.maxInt(u32), "fields[].linkedId must be null or a non-negative 32-bit number");
                try fields.append(a, .{
                    .name = (try strOpt(f, "name", "fields[].name must be a string")) orelse "",
                    .value = (try strOpt(f, "value", "fields[].value must be a string")) orelse "",
                    .value_null = if (jsonx.get(f, "value")) |x| x == .null else true,
                    .type = @enumFromInt(@as(u8, @intCast(t))),
                    .linked_id = if (lid) |x| @intCast(x) else null,
                });
            },
            else => return bad("fields must be an array"),
        }
        d.custom = fields.items;
    }
    if (jsonx.get(j, "passwordHistory")) |hv| {
        var hist: std.ArrayList(HistoryDraft) = .empty;
        switch (hv) {
            .null => {},
            .array => |arr| for (arr.items) |h| {
                if (h != .object) return bad("each of passwordHistory must be an object");
                const when = (try strOpt(h, "lastUsedDate", "passwordHistory[].lastUsedDate must be a string")) orelse "";
                if (when.len > 0 and parseIsoMs(when) == null) return bad("passwordHistory[].lastUsedDate must be an ISO-8601 date and time, such as 2026-11-12T09:30:00.000Z");
                try hist.append(a, .{
                    .password = (try strOpt(h, "password", "passwordHistory[].password must be a string")) orelse "",
                    .last_used = when,
                });
            },
            else => return bad("passwordHistory must be an array"),
        }
        d.history = hist.items;
    }
    if (jsonx.strNonEmpty(j, "revisionDate")) |r| d.expected_revision = r;
    return d;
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

    const personal = try std.json.parseFromSliceLeaky(Value, a, try createBody(a, &key, &d, null, &.{}, uid, 0), .{});
    try std.testing.expectEqualStrings(uid, jsonx.str(personal, "encryptedFor").?);

    const org = try std.json.parseFromSliceLeaky(Value, a, try createBody(a, &key, &d, "org-1", &.{"col-1"}, uid, 0), .{});
    try std.testing.expectEqualStrings(uid, jsonx.str(jsonx.get(org, "cipher").?, "encryptedFor").?);

    const current = try std.json.parseFromSliceLeaky(Value, a, "{\"type\":2,\"name\":\"x\",\"revisionDate\":\"2026-01-01T00:00:00.000Z\",\"secureNote\":{\"type\":0}}", .{});
    d.name = "renamed";
    const upd = try std.json.parseFromSliceLeaky(Value, a, try updateBody(a, std.testing.allocator, &key, current, &d, 0, uid), .{});
    try std.testing.expectEqualStrings(uid, jsonx.str(upd, "encryptedFor").?);
}


test "dropUnchanged keeps only what differs" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var raw: [64]u8 = @splat(9);
    var key = try crypto.SymmetricKey.fromBytes(&raw);
    defer key.wipe();
    const E = struct {
        fn e(al: std.mem.Allocator, k: *const crypto.SymmetricKey, s: []const u8) ![]const u8 {
            return crypto.encrypt(al, k, s);
        }
    };
    const cur_json = try std.fmt.allocPrint(a,
        \\{{"type":1,"name":"{s}","notes":"{s}","folderId":"F1","favorite":false,"reprompt":0,
        \\"login":{{"username":"{s}","password":null,"uris":[{{"uri":"{s}","match":null}}]}},
        \\"fields":[{{"name":"{s}","value":"{s}","type":0,"linkedId":null}}],"edit":true}}
    , .{ try E.e(a, &key, "n"), try E.e(a, &key, "old notes"), try E.e(a, &key, "u"), try E.e(a, &key, "https://x"), try E.e(a, &key, "f"), try E.e(a, &key, "v") });
    const current = try std.json.parseFromSliceLeaky(Value, a, cur_json, .{});
    const in = try std.json.parseFromSliceLeaky(Value, a,
        \\{"name":"n","notes":"new notes","folderId":"f1","favorite":false,"reprompt":0,
        \\"login":{"username":"u","password":null,"uris":[{"uri":"https://x","match":null}]},
        \\"fields":[{"name":"f","value":"v","type":0}],"passwordHistory":[]}
    , .{});
    var d = try draftFromJson(a, in);
    try dropUnchanged(std.testing.allocator, &key, current, &d);
    try std.testing.expectEqualStrings("new notes", d.notes.?);
    try std.testing.expect(d.name == null and !d.folder_set and d.favorite == null and d.reprompt == null);
    try std.testing.expect(d.uris == null and d.custom == null and d.history == null);
    try std.testing.expect(!d.has(.username) and !d.has(.password));
    d.notes = null;
    try std.testing.expect(d.changesNothing());
}
