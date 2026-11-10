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

pub const Attachment = struct { id: []const u8, file_name: ?[]const u8, size_name: []const u8 };

pub const Cipher = struct {
    id: []const u8,
    organization_id: ?[]const u8,
    folder_id: ?[]const u8,
    collection_ids: []const []const u8,
    kind: CipherType,
    favorite: bool,
    reprompt: bool,
    deleted: bool,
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
    edit: bool,
    view_password: bool,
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
        if (jsonx.object(c, "login")) |login| {
            for (jsonx.array(login, "uris")) |u| {
                const us = jsonx.strNonEmpty(u, "uri") orelse continue;
                const m = jsonx.int(u, "match");
                try uris.append(ea, .{ .uri = try ea.dupe(u8, us), .match = if (m) |x| @intCast(std.math.clamp(x, 0, 255)) else null });
            }
            passkeys = @intCast(jsonx.array(login, "fido2Credentials").len);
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
            });
        }
        var cols: std.ArrayList([]const u8) = .empty;
        for (jsonx.array(c, "collectionIds")) |id| switch (id) {
            .string => |s| try cols.append(ea, try ea.dupe(u8, s)),
            else => {},
        };
        const deleted = if (jsonx.get(c, "deletedDate")) |d| d == .string else false;
        return .{
            .id = try ea.dupe(u8, jsonx.str(c, "id") orelse ""),
            .organization_id = try dupeOpt(ea, jsonx.str(c, "organizationId")),
            .folder_id = try dupeOpt(ea, jsonx.str(c, "folderId")),
            .collection_ids = cols.items,
            .kind = kind,
            .favorite = jsonx.boolean(c, "favorite") orelse false,
            .reprompt = (jsonx.int(c, "reprompt") orelse 0) == 1,
            .deleted = deleted,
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
            .edit = jsonx.boolean(c, "edit") orelse true,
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
                if (c.field(.number)) |num| {
                    if (crypto.decryptStr(self.gpa, &key, num)) |n| {
                        defer secure.free(self.gpa, n);
                        if (n.len >= 4) last4 = pa.dupe(u8, n[n.len - 4 ..]) catch "";
                    } else |_| {}
                }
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
            for (part) |ch| {
                s[o] = std.ascii.toLower(ch);
                o += 1;
            }
        }
        for (c.uris) |u| {
            for (u.plain) |ch| {
                s[o] = std.ascii.toLower(ch);
                o += 1;
            }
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

    pub fn decryptField(self: *const Vault, gpa: std.mem.Allocator, c: *const Cipher, kind: FieldKind) !?[]u8 {
        const v = c.field(kind) orelse return null;
        return try self.decryptValue(gpa, c, v);
    }
};

pub fn lessIgnoreCase(a: []const u8, b: []const u8) bool {
    return std.ascii.lessThanIgnoreCase(a, b);
}

/// Case-insensitive substring search over the prepared index. `query` must be
/// lowercase already.
pub fn matches(c: *const Cipher, query_lower: []const u8) bool {
    if (query_lower.len == 0) return true;
    return std.mem.indexOf(u8, c.search, query_lower) != null;
}
