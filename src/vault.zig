//! The decrypted view of a synced vault.
//!
//! Memory model:
//! - `enc` arena: ciphertexts and plaintext metadata copied out of the sync
//!   response (ids, dates). Not secret, but wiped anyway on free.
//! - `plain` arena: what the list needs at all times while unlocked — item
//!   names, subtitles, URIs, folder/collection/org names, the search index.
//!   Wiped when the vault is locked.
//! - Secrets (passwords, TOTP seeds, card numbers, notes, hidden fields, SSH
//!   keys) are decrypted on demand by `decryptField` into caller-owned
//!   buffers, which the UI wipes as soon as the item is deselected.
const std = @import("std");
const secure = @import("secure.zig");
const crypto = @import("crypto.zig");
const rsa = @import("rsa.zig");
const jsonx = @import("jsonx.zig");
const Value = std.json.Value;

pub const CipherType = enum(u8) {
    login = 1,
    secure_note = 2,
    card = 3,
    identity = 4,
    ssh_key = 5,
    _,

    pub fn label(self: CipherType) []const u8 {
        return switch (self) {
            .login => "Login",
            .secure_note => "Secure note",
            .card => "Card",
            .identity => "Identity",
            .ssh_key => "SSH key",
            _ => "Unknown",
        };
    }
};

/// Every encrypted scalar field an item type can have, with its JSON
/// location (sub-object + key) and display label.
pub const FieldKind = enum(u8) {
    username,
    password,
    totp,
    cardholder_name,
    brand,
    number,
    exp_month,
    exp_year,
    code,
    title,
    first_name,
    middle_name,
    last_name,
    address1,
    address2,
    address3,
    city,
    state,
    postal_code,
    country,
    company,
    email,
    phone,
    ssn,
    id_username,
    passport_number,
    license_number,
    ssh_private_key,
    ssh_public_key,
    ssh_fingerprint,

    pub const Info = struct { obj: []const u8, key: []const u8, label: []const u8, secret: bool };

    pub fn info(self: FieldKind) Info {
        return switch (self) {
            .username => .{ .obj = "login", .key = "username", .label = "Username", .secret = false },
            .password => .{ .obj = "login", .key = "password", .label = "Password", .secret = true },
            .totp => .{ .obj = "login", .key = "totp", .label = "Authenticator key", .secret = true },
            .cardholder_name => .{ .obj = "card", .key = "cardholderName", .label = "Cardholder name", .secret = false },
            .brand => .{ .obj = "card", .key = "brand", .label = "Brand", .secret = false },
            .number => .{ .obj = "card", .key = "number", .label = "Number", .secret = true },
            .exp_month => .{ .obj = "card", .key = "expMonth", .label = "Expiration month", .secret = false },
            .exp_year => .{ .obj = "card", .key = "expYear", .label = "Expiration year", .secret = false },
            .code => .{ .obj = "card", .key = "code", .label = "Security code", .secret = true },
            .title => .{ .obj = "identity", .key = "title", .label = "Title", .secret = false },
            .first_name => .{ .obj = "identity", .key = "firstName", .label = "First name", .secret = false },
            .middle_name => .{ .obj = "identity", .key = "middleName", .label = "Middle name", .secret = false },
            .last_name => .{ .obj = "identity", .key = "lastName", .label = "Last name", .secret = false },
            .address1 => .{ .obj = "identity", .key = "address1", .label = "Address 1", .secret = false },
            .address2 => .{ .obj = "identity", .key = "address2", .label = "Address 2", .secret = false },
            .address3 => .{ .obj = "identity", .key = "address3", .label = "Address 3", .secret = false },
            .city => .{ .obj = "identity", .key = "city", .label = "City / Town", .secret = false },
            .state => .{ .obj = "identity", .key = "state", .label = "State / Province", .secret = false },
            .postal_code => .{ .obj = "identity", .key = "postalCode", .label = "Zip / Postal code", .secret = false },
            .country => .{ .obj = "identity", .key = "country", .label = "Country", .secret = false },
            .company => .{ .obj = "identity", .key = "company", .label = "Company", .secret = false },
            .email => .{ .obj = "identity", .key = "email", .label = "Email", .secret = false },
            .phone => .{ .obj = "identity", .key = "phone", .label = "Phone", .secret = false },
            .ssn => .{ .obj = "identity", .key = "ssn", .label = "Social Security number", .secret = true },
            .id_username => .{ .obj = "identity", .key = "username", .label = "Username", .secret = false },
            .passport_number => .{ .obj = "identity", .key = "passportNumber", .label = "Passport number", .secret = true },
            .license_number => .{ .obj = "identity", .key = "licenseNumber", .label = "License number", .secret = true },
            .ssh_private_key => .{ .obj = "sshKey", .key = "privateKey", .label = "Private key", .secret = true },
            .ssh_public_key => .{ .obj = "sshKey", .key = "publicKey", .label = "Public key", .secret = false },
            .ssh_fingerprint => .{ .obj = "sshKey", .key = "keyFingerprint", .label = "Fingerprint", .secret = false },
        };
    }

    pub fn forType(t: CipherType) []const FieldKind {
        return switch (t) {
            .login => &.{ .username, .password, .totp },
            .card => &.{ .cardholder_name, .brand, .number, .exp_month, .exp_year, .code },
            .identity => &.{ .title, .first_name, .middle_name, .last_name, .id_username, .company, .ssn, .passport_number, .license_number, .email, .phone, .address1, .address2, .address3, .city, .state, .postal_code, .country },
            .ssh_key => &.{ .ssh_private_key, .ssh_public_key, .ssh_fingerprint },
            else => &.{},
        };
    }
};

pub const EncField = struct { kind: FieldKind, value: []const u8 };

pub const Uri = struct {
    uri: []const u8, // EncString
    match: ?u8,
    plain: []const u8 = "", // decrypted at load (list/search/launch)
};

pub const CustomFieldType = enum(u8) { text = 0, hidden = 1, boolean = 2, linked = 3, _ };

pub const CustomField = struct {
    name: ?[]const u8,
    value: ?[]const u8,
    type: CustomFieldType,
    linked_id: ?u32,
};

pub const History = struct { password: []const u8, last_used: []const u8 };

pub const Attachment = struct { id: []const u8, file_name: ?[]const u8, size_name: []const u8, size: []const u8 = "", url: ?[]const u8 = null };

pub const Cipher = struct {
    id: []const u8,
    organization_id: ?[]const u8,
    folder_id: ?[]const u8,
    collection_ids: []const []const u8,
    kind: CipherType,
    favorite: bool,
    reprompt: bool,
    deleted: bool,
    deleted_date: ?[]const u8 = null,
    revision_date: []const u8,
    creation_date: []const u8,
    key: ?[]const u8,
    name: ?[]const u8,
    notes: ?[]const u8,
    fields: []const EncField,
    uris: []Uri,
    custom: []const CustomField,
    history: []const History,
    attachments: []const Attachment,
    passkeys: u32,
    /// login.fido2Credentials as the server sent it (JSON, values encrypted)
    fido2_json: ?[]const u8 = null,
    edit: bool,
    view_password: bool,
    /// permissions.delete / .restore; servers without them: as edit
    can_delete: bool,
    can_restore: bool,
    org_use_totp: bool,
    password_revision: ?[]const u8,

    // decrypted list data (plain arena)
    plain_name: []const u8 = "",
    plain_sub: []const u8 = "",
    search: []const u8 = "",
    decrypt_error: bool = false,

    pub fn field(self: *const Cipher, kind: FieldKind) ?[]const u8 {
        for (self.fields) |f| if (f.kind == kind) return f.value;
        return null;
    }
};

pub const Folder = struct { id: []const u8, name: []const u8 };
pub const Collection = struct { id: []const u8, org_id: []const u8, name: []const u8 };
pub const Org = struct { id: []const u8, name: []const u8, key: ?crypto.SymmetricKey, use_totp: bool };

pub const Vault = struct {
    gpa: std.mem.Allocator,
    enc: std.heap.ArenaAllocator,
    plain: std.heap.ArenaAllocator,
    user_key: crypto.SymmetricKey,
    orgs: []Org,
    folders: []Folder,
    collections: []Collection,
    ciphers: []Cipher,
    email: []const u8,
    name: []const u8,
    user_id: []const u8,
    /// Profile private key (EncString), kept to re-derive org keys if needed.
    errors: u32 = 0,

    pub fn deinit(self: *Vault) void {
        self.user_key.wipe();
        for (self.orgs) |*o| if (o.key) |*k| k.wipe();
        // both arenas sit on the wiping allocator: freeing wipes them
        self.plain.deinit();
        self.enc.deinit();
        self.* = undefined;
    }

    /// Build a vault from a /api/sync response. `user_key` is copied.
    pub fn load(gpa: std.mem.Allocator, sync_json: []const u8, user_key: *const crypto.SymmetricKey) !Vault {
        var self: Vault = .{
            .gpa = gpa,
            .enc = .init(gpa),
            .plain = .init(gpa),
            .user_key = user_key.*,
            .orgs = &.{},
            .folders = &.{},
            .collections = &.{},
            .ciphers = &.{},
            .email = "",
            .name = "",
            .user_id = "",
        };
        errdefer self.deinit();
        const ea = self.enc.allocator();
        const pa = self.plain.allocator();

        const parsed = try std.json.parseFromSlice(Value, gpa, sync_json, .{ .max_value_len = std.math.maxInt(usize) });
        defer parsed.deinit();
        const root = parsed.value;
        const profile = jsonx.object(root, "profile") orelse return error.BadSync;
        self.email = try ea.dupe(u8, jsonx.str(profile, "email") orelse "");
        self.name = try ea.dupe(u8, jsonx.str(profile, "name") orelse "");
        self.user_id = try ea.dupe(u8, jsonx.str(profile, "id") orelse "");

        // organizations: key wrapped with our RSA public key
        const orgs_json = jsonx.array(profile, "organizations");
        self.orgs = try ea.alloc(Org, orgs_json.len);
        var have_pk = false;
        var pk: rsa.PrivateKey = undefined;
        defer if (have_pk) pk.deinit();
        for (orgs_json, 0..) |o, i| {
            self.orgs[i] = .{
                .id = try ea.dupe(u8, jsonx.str(o, "id") orelse ""),
                .name = try pa.dupe(u8, jsonx.str(o, "name") orelse "Organization"),
                .key = null,
                .use_totp = jsonx.boolean(o, "useTotp") orelse true,
            };
            const k = jsonx.strNonEmpty(o, "key") orelse continue;
            const es = crypto.EncString.parse(k) catch continue;
            if (es.isRsa()) {
                if (!have_pk) {
                    const pke = jsonx.strNonEmpty(profile, "privateKey") orelse continue;
                    const der = crypto.decryptStr(gpa, &self.user_key, pke) catch continue;
                    defer secure.free(gpa, der);
                    pk = rsa.parsePrivateKey(gpa, der) catch continue;
                    have_pk = true;
                }
                const raw = rsa.decryptEncString(gpa, &pk, es) catch continue;
                defer secure.free(gpa, raw);
                self.orgs[i].key = crypto.SymmetricKey.fromBytes(raw) catch null;
            } else {
                self.orgs[i].key = crypto.decryptKey(gpa, &self.user_key, k) catch null;
            }
        }

        // folders
        const folders_json = jsonx.array(root, "folders");
        self.folders = try ea.alloc(Folder, folders_json.len);
        for (folders_json, 0..) |f, i| {
            const n = jsonx.str(f, "name") orelse "";
            self.folders[i] = .{
                .id = try ea.dupe(u8, jsonx.str(f, "id") orelse ""),
                .name = self.decryptPlain(&self.user_key, n) catch "[decryption error]",
            };
        }
        std.mem.sort(Folder, self.folders, {}, struct {
            fn lt(_: void, a: Folder, b: Folder) bool {
                return lessIgnoreCase(a.name, b.name);
            }
        }.lt);

        // collections
        const cols_json = jsonx.array(root, "collections");
        var cols: std.ArrayList(Collection) = .empty;
        for (cols_json) |c| {
            const org_id = jsonx.str(c, "organizationId") orelse continue;
            const ok = self.orgKey(org_id);
            const n = jsonx.str(c, "name") orelse "";
            try cols.append(ea, .{
                .id = try ea.dupe(u8, jsonx.str(c, "id") orelse ""),
                .org_id = try ea.dupe(u8, org_id),
                .name = if (ok) |k| (self.decryptPlain(k, n) catch "[decryption error]") else "[no key]",
            });
        }
        self.collections = cols.items;

        // ciphers
        const ciphers_json = jsonx.array(root, "ciphers");
        self.ciphers = try ea.alloc(Cipher, ciphers_json.len);
        for (ciphers_json, 0..) |c, i| {
            self.ciphers[i] = try self.parseCipher(c);
            self.decryptListData(&self.ciphers[i]);
        }
        std.mem.sort(Cipher, self.ciphers, {}, struct {
            fn lt(_: void, a: Cipher, b: Cipher) bool {
                if (!std.ascii.eqlIgnoreCase(a.plain_name, b.plain_name)) return lessIgnoreCase(a.plain_name, b.plain_name);
                return lessIgnoreCase(a.plain_sub, b.plain_sub);
            }
        }.lt);
        return self;
    }

    fn orgKey(self: *const Vault, org_id: []const u8) ?*const crypto.SymmetricKey {
        for (self.orgs) |*o| if (std.mem.eql(u8, o.id, org_id)) {
            if (o.key) |*k| return k;
            return null;
        };
        return null;
    }

    pub fn orgName(self: *const Vault, org_id: []const u8) []const u8 {
        for (self.orgs) |o| if (std.mem.eql(u8, o.id, org_id)) return o.name;
        return "Organization";
    }

    pub fn folderName(self: *const Vault, id: []const u8) ?[]const u8 {
        for (self.folders) |f| if (std.mem.eql(u8, f.id, id)) return f.name;
        return null;
    }

    pub fn findCipher(self: *Vault, id: []const u8) ?*Cipher {
        for (self.ciphers) |*c| if (std.mem.eql(u8, c.id, id)) return c;
        return null;
    }

    fn decryptPlain(self: *Vault, key: *const crypto.SymmetricKey, s: []const u8) ![]const u8 {
        if (s.len == 0) return "";
        return crypto.decryptStr(self.plain.allocator(), key, s);
    }

    fn dupeOpt(a: std.mem.Allocator, s: ?[]const u8) !?[]const u8 {
        const v = s orelse return null;
        if (v.len == 0) return null;
        return try a.dupe(u8, v);
    }

    fn parseCipher(self: *Vault, c: Value) !Cipher {
        const ea = self.enc.allocator();
        const kind: CipherType = @enumFromInt(@as(u8, @intCast(std.math.clamp(jsonx.int(c, "type") orelse 0, 0, 255))));
        var fields: std.ArrayList(EncField) = .empty;
        var uris: std.ArrayList(Uri) = .empty;
        var pw_rev: ?[]const u8 = null;
        for (FieldKind.forType(kind)) |fk| {
            const fi = fk.info();
            const obj = jsonx.object(c, fi.obj) orelse continue;
            if (jsonx.strNonEmpty(obj, fi.key)) |v| try fields.append(ea, .{ .kind = fk, .value = try ea.dupe(u8, v) });
        }
        var passkeys: u32 = 0;
        var fido2_json: ?[]const u8 = null;
        if (jsonx.object(c, "login")) |login| {
            for (jsonx.array(login, "uris")) |u| {
                const us = jsonx.strNonEmpty(u, "uri") orelse continue;
                const m = jsonx.int(u, "match");
                try uris.append(ea, .{ .uri = try ea.dupe(u8, us), .match = if (m) |x| @intCast(std.math.clamp(x, 0, 255)) else null });
            }
            passkeys = @intCast(jsonx.array(login, "fido2Credentials").len);
            if (passkeys > 0) fido2_json = try std.json.Stringify.valueAlloc(ea, jsonx.get(login, "fido2Credentials").?, .{});
            pw_rev = try dupeOpt(ea, jsonx.str(login, "passwordRevisionDate"));
        }
        var custom: std.ArrayList(CustomField) = .empty;
        for (jsonx.array(c, "fields")) |f| {
            const lid = jsonx.int(f, "linkedId");
            try custom.append(ea, .{
                .name = try dupeOpt(ea, jsonx.str(f, "name")),
                .value = try dupeOpt(ea, jsonx.str(f, "value")),
                .type = @enumFromInt(@as(u8, @intCast(std.math.clamp(jsonx.int(f, "type") orelse 0, 0, 255)))),
                .linked_id = if (lid) |x| @intCast(std.math.clamp(x, 0, std.math.maxInt(u32))) else null,
            });
        }
        var hist: std.ArrayList(History) = .empty;
        for (jsonx.array(c, "passwordHistory")) |h| {
            const p = jsonx.strNonEmpty(h, "password") orelse continue;
            try hist.append(ea, .{ .password = try ea.dupe(u8, p), .last_used = try ea.dupe(u8, jsonx.str(h, "lastUsedDate") orelse "") });
        }
        var atts: std.ArrayList(Attachment) = .empty;
        for (jsonx.array(c, "attachments")) |a| {
            try atts.append(ea, .{
                .id = try ea.dupe(u8, jsonx.str(a, "id") orelse ""),
                .file_name = try dupeOpt(ea, jsonx.str(a, "fileName")),
                .size_name = try ea.dupe(u8, jsonx.str(a, "sizeName") orelse ""),
                .size = try ea.dupe(u8, jsonx.str(a, "size") orelse ""),
                .url = try dupeOpt(ea, jsonx.str(a, "url")),
            });
        }
        var cols: std.ArrayList([]const u8) = .empty;
        for (jsonx.array(c, "collectionIds")) |id| switch (id) {
            .string => |s| try cols.append(ea, try ea.dupe(u8, s)),
            else => {},
        };
        const deleted = if (jsonx.get(c, "deletedDate")) |d| d == .string else false;
        const edit = jsonx.boolean(c, "edit") orelse true;
        const perms = jsonx.object(c, "permissions");
        return .{
            .id = try ea.dupe(u8, jsonx.str(c, "id") orelse ""),
            .organization_id = try dupeOpt(ea, jsonx.str(c, "organizationId")),
            .folder_id = try dupeOpt(ea, jsonx.str(c, "folderId")),
            .collection_ids = cols.items,
            .kind = kind,
            .favorite = jsonx.boolean(c, "favorite") orelse false,
            .reprompt = (jsonx.int(c, "reprompt") orelse 0) == 1,
            .deleted = deleted,
            .deleted_date = if (deleted) try dupeOpt(ea, jsonx.str(c, "deletedDate")) else null,
            .revision_date = try ea.dupe(u8, jsonx.str(c, "revisionDate") orelse ""),
            .creation_date = try ea.dupe(u8, jsonx.str(c, "creationDate") orelse ""),
            .key = try dupeOpt(ea, jsonx.str(c, "key")),
            .name = try dupeOpt(ea, jsonx.str(c, "name")),
            .notes = try dupeOpt(ea, jsonx.str(c, "notes")),
            .fields = fields.items,
            .uris = uris.items,
            .custom = custom.items,
            .history = hist.items,
            .attachments = atts.items,
            .passkeys = passkeys,
            .fido2_json = fido2_json,
            .edit = edit,
            .can_delete = if (perms) |pv| jsonx.boolean(pv, "delete") orelse edit else edit,
            .can_restore = if (perms) |pv| jsonx.boolean(pv, "restore") orelse edit else edit,
            .view_password = jsonx.boolean(c, "viewPassword") orelse true,
            .org_use_totp = jsonx.boolean(c, "organizationUseTotp") orelse true,
            .password_revision = pw_rev,
        };
    }

    /// The key that encrypts this cipher's fields: its own item key when it
    /// has one (unwrapped with the org or user key), else the org/user key.
    pub fn cipherKey(self: *const Vault, c: *const Cipher) !crypto.SymmetricKey {
        const base: *const crypto.SymmetricKey = if (c.organization_id) |oid|
            (self.orgKey(oid) orelse return error.MissingOrgKey)
        else
            &self.user_key;
        if (c.key) |k| return crypto.decryptKey(self.gpa, base, k);
        return base.*;
    }

    fn decryptListData(self: *Vault, c: *Cipher) void {
        const pa = self.plain.allocator();
        var key = self.cipherKey(c) catch {
            c.decrypt_error = true;
            c.plain_name = "[decryption error]";
            self.errors += 1;
            return;
        };
        defer key.wipe();
        c.plain_name = if (c.name) |n| (self.decryptPlain(&key, n) catch blk: {
            c.decrypt_error = true;
            self.errors += 1;
            break :blk "[decryption error]";
        }) else "";
        // subtitle as the official clients show it
        switch (c.kind) {
            .login => if (c.field(.username)) |u| {
                c.plain_sub = self.decryptPlain(&key, u) catch "";
            },
            .card => {
                const brand = if (c.field(.brand)) |b| (self.decryptPlain(&key, b) catch "") else "";
                var last4: []const u8 = "";
                // an organization's "hide passwords" hides the number, all of it
                if (c.field(.number)) |num| if (c.view_password) {
                    if (crypto.decryptStr(self.gpa, &key, num)) |n| {
                        defer secure.free(self.gpa, n);
                        if (n.len >= 4) last4 = pa.dupe(u8, n[n.len - 4 ..]) catch "";
                    } else |_| {}
                };
                if (brand.len > 0 and last4.len > 0)
                    c.plain_sub = std.fmt.allocPrint(pa, "{s}, *{s}", .{ brand, last4 }) catch ""
                else if (last4.len > 0)
                    c.plain_sub = std.fmt.allocPrint(pa, "*{s}", .{last4}) catch ""
                else
                    c.plain_sub = brand;
            },
            .identity => {
                const first = if (c.field(.first_name)) |v| (self.decryptPlain(&key, v) catch "") else "";
                const last = if (c.field(.last_name)) |v| (self.decryptPlain(&key, v) catch "") else "";
                c.plain_sub = if (first.len > 0 and last.len > 0)
                    std.fmt.allocPrint(pa, "{s} {s}", .{ first, last }) catch ""
                else if (first.len > 0) first else last;
            },
            .ssh_key => if (c.field(.ssh_fingerprint)) |v| {
                c.plain_sub = self.decryptPlain(&key, v) catch "";
            },
            else => {},
        }
        for (c.uris) |*u| u.plain = self.decryptPlain(&key, u.uri) catch "";
        // search text: lowercase name, subtitle and URIs
        var n: usize = c.plain_name.len + c.plain_sub.len + 2;
        for (c.uris) |u| n += u.plain.len + 1;
        const s = pa.alloc(u8, n) catch return;
        var o: usize = 0;
        for ([_][]const u8{ c.plain_name, "\n", c.plain_sub, "\n" }) |part| {
            o += foldCase(s[o..], part).len;
        }
        for (c.uris) |u| {
            o += foldCase(s[o..], u.plain).len;
            s[o] = '\n';
            o += 1;
        }
        c.search = s[0..o];
    }

    /// Decrypt one encrypted value of `c` into `gpa` memory (caller wipes).
    pub fn decryptValue(self: *const Vault, gpa: std.mem.Allocator, c: *const Cipher, enc_value: []const u8) ![]u8 {
        var key = try self.cipherKey(c);
        defer key.wipe();
        return crypto.decryptStr(gpa, &key, enc_value);
    }

    /// The decrypted item in the shape of `bw get item` (plus "deleted",
    /// and "passkeys" in login: the count). All of it is allocated with `a`;
    /// the caller wipes it.
    pub fn itemJson(self: *Vault, a: std.mem.Allocator, c: *const Cipher) !Value {
        var o = std.json.ObjectMap.empty;
        const S = struct {
            fn s(x: []const u8) Value {
                return .{ .string = x };
            }
            fn opt(x: ?[]const u8) Value {
                return if (x) |v| .{ .string = v } else .null;
            }
        };
        try o.put(a, "object", S.s("item"));
        try o.put(a, "id", S.s(c.id));
        try o.put(a, "organizationId", S.opt(c.organization_id));
        try o.put(a, "folderId", S.opt(c.folder_id));
        try o.put(a, "type", .{ .integer = @intFromEnum(c.kind) });
        try o.put(a, "reprompt", .{ .integer = @intFromBool(c.reprompt) });
        try o.put(a, "name", S.s(c.plain_name));
        try o.put(a, "notes", if (c.notes) |n| S.s(try self.decryptValue(a, c, n)) else .null);
        try o.put(a, "favorite", .{ .bool = c.favorite });
        if (c.kind == .login or c.kind == .card or c.kind == .identity or c.kind == .ssh_key) {
            var sub = std.json.ObjectMap.empty;
            for (FieldKind.forType(c.kind)) |fk| {
                // an organization's "hide passwords": not decrypted, as bw get item
                const val = if (!c.view_password and fk.info().secret) null else try self.decryptField(a, c, fk);
                try sub.put(a, fk.info().key, S.opt(val));
            }
            if (c.kind == .login) {
                var uris = std.json.Array.init(a);
                for (c.uris) |u| {
                    var uo = std.json.ObjectMap.empty;
                    try uo.put(a, "match", if (u.match) |m| .{ .integer = m } else .null);
                    try uo.put(a, "uri", S.s(u.plain));
                    try uris.append(.{ .object = uo });
                }
                try sub.put(a, "uris", .{ .array = uris });
                try sub.put(a, "passwordRevisionDate", S.opt(c.password_revision));
                try sub.put(a, "fido2Credentials", try self.fido2Json(a, c));
                try sub.put(a, "passkeys", .{ .integer = c.passkeys });
            }
            try o.put(a, FieldKind.forType(c.kind)[0].info().obj, .{ .object = sub });
        } else if (c.kind == .secure_note) {
            var sub = std.json.ObjectMap.empty;
            try sub.put(a, "type", .{ .integer = 0 });
            try o.put(a, "secureNote", .{ .object = sub });
        }
        var fields = std.json.Array.init(a);
        for (c.custom) |f| {
            var fo = std.json.ObjectMap.empty;
            try fo.put(a, "name", if (f.name) |n| S.s(try self.decryptValue(a, c, n)) else .null);
            const hide = !c.view_password and f.type == .hidden;
            try fo.put(a, "value", if (f.value != null and !hide) S.s(try self.decryptValue(a, c, f.value.?)) else .null);
            try fo.put(a, "type", .{ .integer = @intFromEnum(f.type) });
            try fo.put(a, "linkedId", if (f.linked_id) |l| .{ .integer = l } else .null);
            try fields.append(.{ .object = fo });
        }
        try o.put(a, "fields", .{ .array = fields });
        var hist = std.json.Array.init(a);
        if (c.view_password) for (c.history) |h| {
            var ho = std.json.ObjectMap.empty;
            try ho.put(a, "lastUsedDate", S.s(h.last_used));
            try ho.put(a, "password", S.s(try self.decryptValue(a, c, h.password)));
            try hist.append(.{ .object = ho });
        };
        try o.put(a, "passwordHistory", if (c.view_password) .{ .array = hist } else .null);
        var atts = std.json.Array.init(a);
        for (c.attachments) |at| {
            var ao = std.json.ObjectMap.empty;
            try ao.put(a, "id", S.s(at.id));
            try ao.put(a, "fileName", if (at.file_name) |f| S.s(self.decryptValue(a, c, f) catch "[decryption error]") else .null);
            try ao.put(a, "size", S.s(at.size));
            try ao.put(a, "sizeName", S.s(at.size_name));
            try ao.put(a, "url", S.opt(at.url));
            try atts.append(.{ .object = ao });
        }
        try o.put(a, "attachments", .{ .array = atts });
        var cols = std.json.Array.init(a);
        for (c.collection_ids) |id| try cols.append(S.s(id));
        try o.put(a, "collectionIds", .{ .array = cols });
        try o.put(a, "revisionDate", S.s(c.revision_date));
        try o.put(a, "creationDate", S.s(c.creation_date));
        try o.put(a, "deletedDate", S.opt(c.deleted_date));
        try o.put(a, "deleted", .{ .bool = c.deleted });
        return .{ .object = o };
    }

    /// login.fido2Credentials with every encrypted string decrypted.
    fn fido2Json(self: *Vault, a: std.mem.Allocator, c: *const Cipher) !Value {
        var out = std.json.Array.init(a);
        const raw = c.fido2_json orelse return .{ .array = out };
        const creds = try std.json.parseFromSliceLeaky(Value, a, raw, .{});
        if (creds != .array) return .{ .array = out };
        for (creds.array.items) |cred| {
            if (cred != .object) continue;
            var co = std.json.ObjectMap.empty;
            var it = cred.object.iterator();
            while (it.next()) |e| {
                const v = e.value_ptr.*;
                const plain: Value = if (v == .string and (crypto.EncString.parse(v.string) catch null) != null)
                    .{ .string = self.decryptValue(a, c, v.string) catch "[decryption error]" }
                else
                    v;
                try co.put(a, e.key_ptr.*, plain);
            }
            try out.append(.{ .object = co });
        }
        return .{ .array = out };
    }

    pub fn decryptField(self: *const Vault, gpa: std.mem.Allocator, c: *const Cipher, kind: FieldKind) !?[]u8 {
        const v = c.field(kind) orelse return null;
        return try self.decryptValue(gpa, c, v);
    }
};

/// `s` in lowercase, for case-insensitive search: ASCII, Latin-1, Latin
/// Extended-A and Additional, Greek, Cyrillic, Armenian and fullwidth Latin
/// (what `toLowerCase` does for them; final sigma folds to σ). Never longer than `s`; `out` must
/// hold `s.len` bytes. Bytes that are not UTF-8 are copied as they are.
pub fn foldCase(out: []u8, s: []const u8) []u8 {
    var o: usize = 0;
    var i: usize = 0;
    while (i < s.len) {
        var cp = decodeAt(s, i) orelse {
            out[o] = s[i]; // not UTF-8: the byte as it is
            o += 1;
            i += 1;
            continue;
        };
        i += std.unicode.utf8CodepointSequenceLength(cp) catch 1;
        // decomposed text (NFD) folds as composed (NFC): a letter takes the
        // marks it has a precomposed form with
        while (i < s.len) {
            const mark = decodeAt(s, i) orelse break;
            const comp = composePair(cp, mark) orelse break;
            cp = comp;
            i += std.unicode.utf8CodepointSequenceLength(mark) catch 1;
        }
        o += std.unicode.utf8Encode(lowerCp(cp), out[o..]) catch unreachable;
    }
    return out[0..o];
}

fn decodeAt(s: []const u8, i: usize) ?u21 {
    const n = std.unicode.utf8ByteSequenceLength(s[i]) catch return null;
    if (i + n > s.len) return null;
    return std.unicode.utf8Decode(s[i..][0..n]) catch null;
}

const unicode = @import("unicode_tables.zig");

fn lowerCp(u: u21) u21 {
    if (u < 0x80) return if (u >= 'A' and u <= 'Z') u + 32 else u;
    if (u > 0xFFFF) return u;
    var lo: usize = 0;
    var hi: usize = unicode.lower.len;
    while (lo < hi) {
        const m = (lo + hi) / 2;
        const k = unicode.lower[m][0];
        if (k == u) return unicode.lower[m][1];
        if (k < u) lo = m + 1 else hi = m;
    }
    return u;
}

fn composePair(a: u21, b: u21) ?u21 {
    if (a > 0xFFFF or b < 0x300 or b > 0xFFFF) return null;
    var lo: usize = 0;
    var hi: usize = unicode.compose.len;
    while (lo < hi) {
        const m = (lo + hi) / 2;
        const r = unicode.compose[m];
        if (r[0] == a and r[1] == b) return r[2];
        if (r[0] < a or (r[0] == a and r[1] < b)) lo = m + 1 else hi = m;
    }
    return null;
}

/// The field a linked custom field points at (Bitwarden's LoginLinkedId,
/// CardLinkedId and IdentityLinkedId).
pub fn linkedLabel(id: u32) []const u8 {
    return switch (id) {
        100 => "Username",
        101 => "Password",
        300 => "Cardholder name",
        301 => "Expiration month",
        302 => "Expiration year",
        303 => "Security code",
        304 => "Brand",
        305 => "Number",
        400 => "Title",
        401 => "Middle name",
        402 => "Address 1",
        403 => "Address 2",
        404 => "Address 3",
        405 => "City",
        406 => "State / Province",
        407 => "Zip / Postal code",
        408 => "Country",
        409 => "Company",
        410 => "Email",
        411 => "Phone",
        412 => "Social security number",
        413 => "Username",
        414 => "Passport number",
        415 => "License number",
        416 => "First name",
        417 => "Last name",
        418 => "Full name",
        else => "a field",
    };
}

pub fn lessIgnoreCase(a: []const u8, b: []const u8) bool {
    return std.ascii.lessThanIgnoreCase(a, b);
}

/// Case-insensitive substring search over the prepared index. `query` must be
/// lowercase already.
pub fn matches(c: *const Cipher, query_lower: []const u8) bool {
    if (query_lower.len == 0) return true;
    return std.mem.indexOf(u8, c.search, query_lower) != null;
}


/// An item name as one line of the list or the header: control characters
/// (newline, tab, NUL…) become spaces, runs of blanks collapse, the ends
/// are trimmed, and a name with nothing visible left is "(no name)".
/// Longer names are cut at `buf.len` on a character boundary.
pub fn displayName(buf: []u8, name: []const u8) []const u8 {
    var n: usize = 0;
    var space = true; // drop leading blanks
    var i: usize = 0;
    while (i < name.len) {
        const len = std.unicode.utf8ByteSequenceLength(name[i]) catch 1;
        const ch = name[i..@min(name.len, i + len)];
        const blank = ch.len == 1 and (ch[0] < 0x20 or ch[0] == 0x7f or ch[0] == ' ');
        if (blank) {
            if (!space and n < buf.len) {
                buf[n] = ' ';
                n += 1;
            }
            space = true;
        } else {
            if (n + ch.len > buf.len) break;
            @memcpy(buf[n..][0..ch.len], ch);
            n += ch.len;
            space = false;
        }
        i += ch.len;
    }
    while (n > 0 and buf[n - 1] == ' ') n -= 1;
    return if (n == 0) "(no name)" else buf[0..n];
}
