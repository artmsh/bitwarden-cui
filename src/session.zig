//! Account lifecycle: login, unlock, sync, lock, logout and vault writes.
//!
//! Every method here may block on the network or a KDF; the GUI calls them
//! from its worker thread only.
const std = @import("std");
const secure = @import("secure.zig");
const crypto = @import("crypto.zig");
const api = @import("api.zig");
const jsonx = @import("jsonx.zig");
const store_mod = @import("store.zig");
const vault_mod = @import("vault.zig");
const edit = @import("edit.zig");

pub const Store = store_mod.Store;
pub const Account = store_mod.Account;

extern "c" fn time(t: ?*i64) i64;

pub fn unixNow() i64 {
    return time(null);
}

pub fn unixMs() i64 {
    var tv: std.c.timeval = undefined;
    _ = std.c.gettimeofday(&tv, null);
    return @as(i64, tv.sec) * 1000 + @divTrunc(@as(i64, tv.usec), 1000);
}

pub const LoginOutcome = union(enum) {
    ok,
    /// owned by the caller: deinit with the session's gpa
    two_factor: api.TwoFactorChallenge,
    failed: []u8,
};

pub const Session = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    store: *Store,
    http: api.Http,
    device_id: [36]u8,

    account_arena: std.heap.ArenaAllocator,
    account: ?Account = null,
    /// account.json exists but could not be read
    account_error: ?anyerror = null,
    env: ?api.Env = null,

    // unlocked state
    user_key: ?crypto.SymmetricKey = null,
    refresh_token: ?[]u8 = null,
    access_token: ?[]u8 = null,
    access_expires: i64 = 0,
    vault: ?vault_mod.Vault = null,
    last_sync: i64 = 0,

    /// Set by the GUI: `vault` is replaced or torn down only while this is
    /// held (the UI thread holds it while it reads the vault), and
    /// `vault_gen` changes each time. Everything else in a Session belongs
    /// to the one thread that calls its methods.
    guard: ?*std.Io.Mutex = null,
    vault_gen: u64 = 0,

    pub fn init(gpa: std.mem.Allocator, io: std.Io, store: *Store) !Session {
        var s: Session = .{
            .gpa = gpa,
            .io = io,
            .store = store,
            .http = api.Http.init(gpa, io),
            .device_id = undefined,
            .account_arena = .init(gpa),
        };
        try store.deviceId(&s.device_id);
        s.account = Account.load(s.account_arena.allocator(), store) catch |e| blk: {
            s.account_error = e;
            break :blk null;
        };
        if (s.account) |a| s.env = try api.Env.fromBase(gpa, a.server);
        return s;
    }

    pub fn deinit(self: *Session) void {
        self.lock();
        if (self.env) |*e| e.deinit(self.gpa);
        self.account_arena.deinit();
        self.http.deinit();
    }

    pub fn hasAccount(self: *const Session) bool {
        return self.account != null;
    }

    pub fn isUnlocked(self: *const Session) bool {
        return self.user_key != null;
    }

    fn guardLock(self: *Session) void {
        if (self.guard) |m| m.lockUncancelable(self.io);
    }
    fn guardUnlock(self: *Session) void {
        if (self.guard) |m| m.unlock(self.io);
    }

    /// Replace the vault (null: drop it) under the guard.
    fn setVault(self: *Session, v: ?vault_mod.Vault) void {
        self.guardLock();
        defer self.guardUnlock();
        if (self.vault) |*old| old.deinit();
        self.vault = v;
        self.vault_gen +%= 1;
    }

    /// Forget every decrypted secret. The account stays on disk.
    pub fn lock(self: *Session) void {
        self.setVault(null);
        if (self.user_key) |*k| k.wipe();
        self.user_key = null;
        if (self.refresh_token) |t| secure.free(self.gpa, t);
        self.refresh_token = null;
        if (self.access_token) |t| secure.free(self.gpa, t);
        self.access_token = null;
        self.access_expires = 0;
        self.http.reset();
    }

    /// Drop the keys and tokens of a session the server ended; the vault
    /// and the account (replaced next by a new login) stay.
    fn endTokens(self: *Session) void {
        if (self.user_key) |*k| k.wipe();
        self.user_key = null;
        if (self.refresh_token) |t| secure.free(self.gpa, t);
        self.refresh_token = null;
        if (self.access_token) |t| secure.free(self.gpa, t);
        self.access_token = null;
        self.access_expires = 0;
        if (self.env) |*e| e.deinit(self.gpa);
        self.env = null;
        self.http.reset();
    }

    pub fn logout(self: *Session) void {
        self.lock();
        self.store.delete("account.json");
        self.store.delete("vault.json");
        self.store.delete("touchid.json");
        self.account = null;
        if (self.env) |*e| e.deinit(self.gpa);
        self.env = null;
        _ = self.account_arena.reset(.free_all);
    }

    const remember_file = "remember-2fa.json";

    /// {"<email>": "<EncString>"}: two-step "remember me" tokens. They
    /// survive logout (as in the official clients) and can only be read with
    /// the master password.
    fn loadRemembered(self: *Session, email: []const u8, key: *const crypto.SymmetricKey) ?[]u8 {
        const data = (self.store.read(self.gpa, remember_file) catch return null) orelse return null;
        defer self.gpa.free(data);
        const p = std.json.parseFromSlice(std.json.Value, self.gpa, data, .{}) catch return null;
        defer p.deinit();
        const enc = jsonx.str(p.value, email) orelse return null;
        return crypto.decryptStr(self.gpa, key, enc) catch null;
    }

    fn writeRemembered(self: *Session, email: []const u8, enc: ?[]const u8) !void {
        var arena: std.heap.ArenaAllocator = .init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        var obj: std.json.ObjectMap = .empty;
        if (try self.store.read(a, remember_file)) |data| {
            if (std.json.parseFromSliceLeaky(std.json.Value, a, data, .{})) |v| {
                if (v == .object) obj = v.object;
            } else |_| {}
        }
        _ = obj.orderedRemove(email);
        if (enc) |e| try obj.put(a, email, .{ .string = e });
        try self.store.write(remember_file, try std.json.Stringify.valueAlloc(a, std.json.Value{ .object = obj }, .{}));
    }

    fn saveRemembered(self: *Session, email: []const u8, key: *const crypto.SymmetricKey, token: []const u8) !void {
        const enc = try crypto.encrypt(self.gpa, key, token);
        defer self.gpa.free(enc);
        try self.writeRemembered(email, enc);
    }

    fn forgetRemembered(self: *Session, email: []const u8) void {
        self.writeRemembered(email, null) catch {};
    }

    fn normalizedEmail(buf: []u8, email: []const u8) ![]u8 {
        return crypto.normalizeEmailAscii(buf, email) orelse error.UnsupportedEmail;
    }

    /// Full login with the master password (and a 2FA code on the second call).
    pub fn login(self: *Session, server: []const u8, email_in: []const u8, password: []const u8, two_factor: ?api.TwoFactorInput) !LoginOutcome {
        return self.loginAs(server, email_in, password, two_factor, false);
    }

    /// Log in again after the server ended this device's session, as the
    /// same account: the vault in memory and the offline copy on disk stay.
    pub fn relogin(self: *Session, password: []const u8, two_factor: ?api.TwoFactorInput) !LoginOutcome {
        const acct = self.account orelse return error.NoAccount;
        var sb: [512]u8 = undefined;
        var eb: [256]u8 = undefined;
        if (acct.server.len > sb.len or acct.email.len > eb.len) return error.NoAccount;
        @memcpy(sb[0..acct.server.len], acct.server);
        @memcpy(eb[0..acct.email.len], acct.email);
        return self.loginAs(sb[0..acct.server.len], eb[0..acct.email.len], password, two_factor, true);
    }

    fn loginAs(self: *Session, server: []const u8, email_in: []const u8, password: []const u8, two_factor: ?api.TwoFactorInput, keep: bool) !LoginOutcome {
        const gpa = self.gpa;
        try api.requireServer(server);
        var env = try api.Env.fromBase(gpa, server);
        var env_owned = true; // until handed to self.env
        defer if (env_owned) env.deinit(gpa);
        var email_buf: [256]u8 = undefined;
        const email = try normalizedEmail(&email_buf, email_in);

        const pre = try api.prelogin(&self.http, &env, email);
        var master_key = try crypto.deriveMasterKey(self.io, password, email, pre.kdf);
        defer secure.zero(&master_key);
        var hash = crypto.masterPasswordHash(&master_key, password);
        defer secure.zero(&hash);
        var hash_b64_buf: [44]u8 = undefined;
        defer secure.zero(&hash_b64_buf);
        const hash_b64 = std.base64.standard.Encoder.encode(&hash_b64_buf, &hash);

        // a "remember me" token from an earlier two-step login of this
        // account, kept encrypted with the stretched master key
        var stretched = crypto.stretchMasterKey(&master_key);
        defer stretched.wipe();
        const remembered = if (two_factor == null) self.loadRemembered(email, &stretched) else null;
        defer if (remembered) |r| secure.free(gpa, r);

        var res = try api.login(&self.http, &env, email, hash_b64, &self.device_id, two_factor, remembered);
        switch (res) {
            .failed => |m| return .{ .failed = m },
            .two_factor => |tf| {
                if (remembered != null) self.forgetRemembered(email); // expired or revoked
                return .{ .two_factor = tf };
            },
            .ok => {},
        }
        defer res.deinit(gpa);
        const tokens = &res.ok;
        if (tokens.two_factor_token) |t| self.saveRemembered(email, &stretched, t) catch {};
        const protected = tokens.key orelse return error.NoUserKey;
        var user_key = crypto.unwrapUserKey(gpa, &master_key, protected) catch return error.CannotDecryptUserKey;
        errdefer user_key.wipe();

        // replace any previous state; logging in again as the same account
        // keeps the vault and its offline copy
        const subject = api.jwtSubject(gpa, tokens.access_token);
        defer if (subject) |sub| gpa.free(sub);
        const same = keep and self.account != null and subject != null and std.mem.eql(u8, self.account.?.user_id, subject.?);
        if (same) self.endTokens() else self.logout();
        const aa = self.account_arena.allocator();
        const rt_enc = try crypto.encrypt(aa, &user_key, tokens.refresh_token);
        const user_id = try aa.dupe(u8, subject orelse "");
        self.account = .{
            .server = try aa.dupe(u8, std.mem.trim(u8, server, " \t\r\n")),
            .email = try aa.dupe(u8, email),
            .user_id = user_id,
            .kdf = tokens.kdf orelse pre.kdf,
            .protected_user_key = try aa.dupe(u8, protected),
            .protected_private_key = if (tokens.private_key) |p| try aa.dupe(u8, p) else null,
            .refresh_token_enc = rt_enc,
            .two_factor_remember_enc = null,
        };
        try self.account.?.save(self.store);
        self.env = env;
        env_owned = false;
        self.user_key = user_key;
        self.refresh_token = try gpa.dupe(u8, tokens.refresh_token);
        self.access_token = try gpa.dupe(u8, tokens.access_token);
        self.access_expires = unixNow() + tokens.expires_in - 60;
        // the caller syncs next (separately, so a sync failure is not a login failure)
        return .ok;
    }

    /// Ask the server to email a two-factor code.
    pub fn sendEmailCode(self: *Session, server: []const u8, email_in: []const u8, password: []const u8) !void {
        const gpa = self.gpa;
        try api.requireServer(server);
        var env = try api.Env.fromBase(gpa, server);
        defer env.deinit(gpa);
        var email_buf: [256]u8 = undefined;
        const email = try normalizedEmail(&email_buf, email_in);
        const pre = try api.prelogin(&self.http, &env, email);
        var mk = try crypto.deriveMasterKey(self.io, password, email, pre.kdf);
        defer secure.zero(&mk);
        var hash = crypto.masterPasswordHash(&mk, password);
        defer secure.zero(&hash);
        var hb: [44]u8 = undefined;
        defer secure.zero(&hb);
        try api.sendEmailCode(&self.http, &env, email, std.base64.standard.Encoder.encode(&hb, &hash), &self.device_id);
    }

    /// Offline unlock: the master password is checked by the MAC on the
    /// protected user key. Loads the cached vault if there is one.
    pub fn unlock(self: *Session, password: []const u8) !void {
        const gpa = self.gpa;
        const acct = self.account orelse return error.NoAccount;
        var master_key = try crypto.deriveMasterKey(self.io, password, acct.email, acct.kdf);
        defer secure.zero(&master_key);
        var user_key = crypto.unwrapUserKey(gpa, &master_key, acct.protected_user_key) catch |e| switch (e) {
            error.MacMismatch, error.BadPadding => return error.WrongPassword,
            else => return e,
        };
        errdefer user_key.wipe();
        const rt = crypto.decryptStr(gpa, &user_key, acct.refresh_token_enc) catch return error.WrongPassword;
        try self.openWith(user_key, rt);
    }

    /// Unlock with the user key from Touch ID (touchid.unlockKey checked it
    /// against the account). Same state as `unlock`.
    pub fn unlockWithKey(self: *Session, user_key: crypto.SymmetricKey) !void {
        const acct = self.account orelse return error.NoAccount;
        var k = user_key;
        errdefer k.wipe();
        const rt = try crypto.decryptStr(self.gpa, &k, acct.refresh_token_enc);
        try self.openWith(k, rt);
    }

    fn openWith(self: *Session, user_key: crypto.SymmetricKey, rt: []u8) !void {
        const gpa = self.gpa;
        self.lock();
        self.user_key = user_key;
        self.refresh_token = rt;
        if (try self.store.read(gpa, "vault.json")) |data| {
            defer secure.free(gpa, data);
            self.setVault(vault_mod.Vault.load(gpa, data, &self.user_key.?) catch null);
        }
    }

    /// Master password re-prompt: true when `password` opens the account's
    /// user key. Changes nothing.
    pub fn verifyPassword(self: *Session, password: []const u8) !bool {
        const acct = self.account orelse return error.NoAccount;
        var master_key = try crypto.deriveMasterKey(self.io, password, acct.email, acct.kdf);
        defer secure.zero(&master_key);
        var k = crypto.unwrapUserKey(self.gpa, &master_key, acct.protected_user_key) catch |e| switch (e) {
            error.MacMismatch, error.BadPadding => return false,
            else => return e,
        };
        k.wipe();
        return true;
    }

    fn ensureAccessToken(self: *Session) !void {
        if (self.access_token != null and unixNow() < self.access_expires) return;
        const rt = self.refresh_token orelse return error.Locked;
        var t = api.refresh(&self.http, &self.env.?, rt) catch |e| switch (e) {
            error.Unauthorized => return error.SessionExpired,
            else => return e,
        };
        defer t.deinit(self.gpa);
        if (self.access_token) |old| secure.free(self.gpa, old);
        self.access_token = try self.gpa.dupe(u8, t.access_token);
        self.access_expires = unixNow() + t.expires_in - 60;
        if (!std.mem.eql(u8, t.refresh_token, rt)) {
            // rotated refresh token: persist the new one
            secure.free(self.gpa, rt);
            self.refresh_token = try self.gpa.dupe(u8, t.refresh_token);
            var acct = self.account.?;
            acct.refresh_token_enc = try crypto.encrypt(self.account_arena.allocator(), &self.user_key.?, t.refresh_token);
            self.account = acct;
            try acct.save(self.store);
        }
    }

    /// An authenticated request; refreshes the access token once on 401.
    fn call(self: *Session, method: std.http.Method, path: []const u8, body: ?[]const u8) !api.Response {
        try self.ensureAccessToken();
        return api.call(&self.http, &self.env.?, self.access_token.?, method, path, body) catch |e| switch (e) {
            error.Unauthorized => {
                self.access_expires = 0;
                try self.ensureAccessToken();
                return api.call(&self.http, &self.env.?, self.access_token.?, method, path, body);
            },
            else => return e,
        };
    }

    pub fn sync(self: *Session) !void {
        const gpa = self.gpa;
        if (self.user_key == null) return error.Locked;
        var res = try self.call(.GET, "/sync?excludeDomains=true", null);
        defer res.deinit(gpa);
        if (!res.ok()) return self.httpError(&res);
        var v = try vault_mod.Vault.load(gpa, res.body, &self.user_key.?);
        errdefer v.deinit();
        try self.store.write("vault.json", res.body);
        self.setVault(v);
        self.last_sync = unixNow();
        // keep the protected private key current (it can be set up later)
        if (self.account.?.protected_private_key == null) {
            const p = std.json.parseFromSlice(std.json.Value, gpa, res.body, .{}) catch return;
            defer p.deinit();
            if (jsonx.object(p.value, "profile")) |prof| if (jsonx.strNonEmpty(prof, "privateKey")) |pk| {
                var acct = self.account.?;
                acct.protected_private_key = try self.account_arena.allocator().dupe(u8, pk);
                self.account = acct;
                try acct.save(self.store);
            };
        }
    }

    // ---------------- writes ----------------

    fn ownerKey(self: *Session, organization_id: ?[]const u8) !*const crypto.SymmetricKey {
        const v = &(self.vault orelse return error.Locked);
        if (organization_id) |oid| {
            for (v.orgs) |*o| if (std.mem.eql(u8, o.id, oid)) {
                if (o.key) |*k| return k;
            };
            return error.MissingOrgKey;
        }
        return &self.user_key.?;
    }

    /// The account's user id (sync profile first, then the token subject):
    /// cipher writes carry it as `encryptedFor`.
    fn userId(self: *const Session) ![]const u8 {
        if (self.vault) |*v| if (v.user_id.len > 0) return v.user_id;
        if (self.account) |a| if (a.user_id.len > 0) return a.user_id;
        return error.BadResponse;
    }

    /// Create an item; returns its id (allocated with gpa).
    pub fn createCipher(self: *Session, d: *const edit.Draft, organization_id: ?[]const u8, collection_ids: []const []const u8) ![]u8 {
        var arena: std.heap.ArenaAllocator = .init(self.gpa);
        defer arena.deinit();
        const key = try self.ownerKey(organization_id);
        const body = try edit.createBody(arena.allocator(), key, d, organization_id, collection_ids, try self.userId(), unixMs());
        var res = try self.call(.POST, if (organization_id != null) "/ciphers/create" else "/ciphers", body);
        defer res.deinit(self.gpa);
        if (!res.ok()) return self.httpError(&res);
        const p = try std.json.parseFromSlice(std.json.Value, self.gpa, res.body, .{});
        defer p.deinit();
        const id = try self.gpa.dupe(u8, jsonx.str(p.value, "id") orelse return error.BadResponse);
        errdefer self.gpa.free(id);
        try self.sync();
        return id;
    }

    pub const Updated = enum { updated, unchanged };

    /// Save a draft over the item as the server has it now. Only what
    /// differs is sent; nothing at all when nothing differs (.unchanged). An
    /// item of a read-only collection takes only the member's folder and
    /// favorite, through the server's partial update; anything else is
    /// error.ReadOnly.
    pub fn updateCipher(self: *Session, id: []const u8, d_in: *const edit.Draft) !Updated {
        const gpa = self.gpa;
        var arena: std.heap.ArenaAllocator = .init(gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const path = try std.fmt.allocPrint(a, "/ciphers/{s}", .{id});
        var cur = try self.call(.GET, path, null);
        defer cur.deinit(gpa);
        if (!cur.ok()) return if (itemGone(gpa, &cur)) error.ItemGone else self.httpError(&cur);
        const current = try std.json.parseFromSliceLeaky(std.json.Value, a, cur.body, .{});
        var key = try self.keyForRaw(current);
        defer key.wipe();
        var d = d_in.*;
        if (d.expected_revision) |want| {
            if (!edit.sameRevision(want, jsonx.str(current, "revisionDate") orelse "")) return error.Conflict;
        }
        try edit.dropUnchanged(gpa, &key, current, &d);
        if (d.changesNothing()) return .unchanged;
        if (!(jsonx.boolean(current, "edit") orelse true)) {
            if (!d.onlyFolderFavorite()) return error.ReadOnly;
            const folder: ?[]const u8 = if (d.folder_set) d.folder_id else jsonx.strNonEmpty(current, "folderId");
            const body = try std.json.Stringify.valueAlloc(a, .{
                .folderId = folder,
                .favorite = d.favorite orelse (jsonx.boolean(current, "favorite") orelse false),
            }, .{});
            var res = try self.call(.PUT, try std.fmt.allocPrint(a, "/ciphers/{s}/partial", .{id}), body);
            defer res.deinit(gpa);
            if (!res.ok()) return if (itemGone(gpa, &res)) error.ItemGone else self.httpError(&res);
            try self.sync();
            return .updated;
        }
        const body = try edit.updateBody(a, gpa, &key, current, &d, unixMs(), try self.userId());
        var res = try self.call(.PUT, path, body);
        defer res.deinit(gpa);
        if (!res.ok()) return if (itemGone(gpa, &res)) error.ItemGone else self.httpError(&res);
        try self.sync();
        return .updated;
    }

    /// The server no longer has the item (Bitwarden: 404; Vaultwarden: 400
    /// "Cipher doesn't exist").
    fn itemGone(gpa: std.mem.Allocator, res: *const api.Response) bool {
        if (res.status == 404) return true;
        const m = api.errorMessage(gpa, res.body, res.status);
        defer gpa.free(m);
        return std.mem.eql(u8, m, "Cipher doesn't exist") or std.mem.eql(u8, m, "Resource not found.");
    }

    /// The field key of a cipher as the server returned it.
    fn keyForRaw(self: *Session, c: std.json.Value) !crypto.SymmetricKey {
        const base = try self.ownerKey(jsonx.strNonEmpty(c, "organizationId"));
        if (jsonx.strNonEmpty(c, "key")) |k| return crypto.decryptKey(self.gpa, base, k);
        return base.*;
    }

    pub fn deleteCipher(self: *Session, id: []const u8, permanent: bool) !void {
        var buf: [128]u8 = undefined;
        var res = if (permanent)
            try self.call(.DELETE, try std.fmt.bufPrint(&buf, "/ciphers/{s}", .{id}), null)
        else
            try self.call(.PUT, try std.fmt.bufPrint(&buf, "/ciphers/{s}/delete", .{id}), null);
        defer res.deinit(self.gpa);
        if (!res.ok()) return self.httpError(&res);
        try self.sync();
    }

    pub fn restoreCipher(self: *Session, id: []const u8) !void {
        var buf: [128]u8 = undefined;
        var res = try self.call(.PUT, try std.fmt.bufPrint(&buf, "/ciphers/{s}/restore", .{id}), null);
        defer res.deinit(self.gpa);
        if (!res.ok()) return self.httpError(&res);
        try self.sync();
    }

    /// The new folder's id (owned by the caller).
    pub fn createFolder(self: *Session, name_in: []const u8) ![]u8 {
        const name = try folderName(name_in);
        var arena: std.heap.ArenaAllocator = .init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const enc = try crypto.encrypt(a, &self.user_key.?, name);
        const body = try std.json.Stringify.valueAlloc(a, .{ .name = enc }, .{});
        var res = try self.call(.POST, "/folders", body);
        defer res.deinit(self.gpa);
        if (!res.ok()) return self.httpError(&res);
        const created = std.json.parseFromSliceLeaky(std.json.Value, a, res.body, .{}) catch return error.BadResponse;
        const id = try self.gpa.dupe(u8, jsonx.strNonEmpty(created, "id") orelse jsonx.strNonEmpty(created, "Id") orelse return error.BadResponse);
        errdefer self.gpa.free(id);
        try self.sync();
        return id;
    }

    pub fn renameFolder(self: *Session, id: []const u8, name_in: []const u8) !void {
        const name = try folderName(name_in);
        var arena: std.heap.ArenaAllocator = .init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const enc = try crypto.encrypt(a, &self.user_key.?, name);
        const body = try std.json.Stringify.valueAlloc(a, .{ .name = enc }, .{});
        var res = try self.call(.PUT, try std.fmt.allocPrint(a, "/folders/{s}", .{id}), body);
        defer res.deinit(self.gpa);
        if (!res.ok()) return self.httpError(&res);
        try self.sync();
    }

    pub fn deleteFolder(self: *Session, id: []const u8) !void {
        var buf: [128]u8 = undefined;
        var res = try self.call(.DELETE, try std.fmt.bufPrint(&buf, "/folders/{s}", .{id}), null);
        defer res.deinit(self.gpa);
        if (!res.ok()) return self.httpError(&res);
        try self.sync();
    }

    fn httpError(self: *Session, res: *const api.Response) error{ServerError} {
        _ = api.recordRefusal(self.gpa, res) catch {};
        return error.ServerError;
    }

    /// The server's message for the last refused request on this thread.
    pub fn lastError() []const u8 {
        return api.lastErrorMessage();
    }
};


pub const max_folder_name = 1000;

/// A folder name as the clients store it: trimmed, not empty, bounded.
pub fn folderName(name: []const u8) error{ EmptyName, NameTooLong }![]const u8 {
    const t = std.mem.trim(u8, name, " \t\r\n");
    if (t.len == 0) return error.EmptyName;
    if (t.len > max_folder_name) return error.NameTooLong;
    return t;
}

/// A sentence for any error the core or the transport returns, for the CLI
/// and the window alike. Never a bare error name, never trailing blanks.
/// "250 ms", "1.5 seconds", "300 seconds".
pub fn durationText(buf: []u8, ms: u64) []const u8 {
    if (ms < 1000) return std.fmt.bufPrint(buf, "{d} ms", .{ms}) catch "";
    if (ms % 1000 == 0) return std.fmt.bufPrint(buf, "{d} seconds", .{ms / 1000}) catch "";
    return std.fmt.bufPrint(buf, "{d:.1} seconds", .{@as(f64, @floatFromInt(ms)) / 1000.0}) catch "";
}

pub fn describeError(buf: []u8, e: anyerror) []const u8 {
    const t = describe(buf, e);
    return std.mem.trimEnd(u8, t, " ");
}

fn describe(buf: []u8, e: anyerror) []const u8 {
    const p = struct {
        fn f(b: []u8, comptime fmt: []const u8, args: anytype) []const u8 {
            return std.fmt.bufPrint(b, fmt, args) catch b[0..0];
        }
    }.f;
    const server_says = api.lastErrorMessage();
    return switch (e) {
        error.NoServer => "No server address was given. For Bitwarden's cloud, use https://vault.bitwarden.com (or https://vault.bitwarden.eu).",
        error.InsecureServer => "The server address must start with https:// (the login would otherwise travel unencrypted).",
        error.Timeout => p(buf, "The server did not answer for {d:.1} seconds; giving up.", .{@as(f64, @floatFromInt(api.lastTimeoutMs())) / 1000.0}),
        error.ItemGone => "This item was deleted on another device.",
        error.Deadline => blk: {
            var d: [32]u8 = undefined;
            break :blk p(buf, "The server was still answering after {s}; giving up.", .{durationText(&d, api.lastTimeoutMs())});
        },
        error.ResponseTooLarge => p(buf, "The server's answer is larger than {d} MiB; giving up.", .{api.Http.default_max_response >> 20}),
        error.ConnectionRefused => "Cannot reach the server: the connection was refused.",
        error.UnknownHostName => "Cannot reach the server: its host name was not found.",
        error.NetworkUnreachable, error.HostUnreachable => "Cannot reach the server: the network or the host is unreachable.",
        error.ConnectionTimedOut => "Cannot reach the server: the connection timed out.",
        error.ConnectionResetByPeer => "The server closed the connection.",
        error.TlsInitializationFailed => "The secure connection (TLS) to the server failed. Servers that offer only TLS 1.2 with an ECDSA certificate are not supported.",
        error.CertificateNotTrusted => p(buf, "Secure connection failed: {s}", .{@import("trust.zig").lastFailure()}),
        error.Network => "Cannot reach the server (network error).",
        error.ServerError, error.Http => if (server_says.len > 0) p(buf, "{s}", .{server_says}) else "The server refused the request.",
        error.BadResponse, error.BadSync => "The server sent a response this client cannot read.",
        error.WrongPassword => "Invalid master password.",
        error.SessionExpired, error.Unauthorized => "Your session has expired. Log in again.",
        error.UnsupportedEmail => "This email address is not supported.",
        error.CannotDecryptUserKey, error.NoUserKey => "The account key could not be decrypted.",
        error.MissingOrgKey => "The organization's key is not available to this account.",
        error.NoAccount => "Not logged in.",
        error.Locked => "The vault is locked.",
        error.BadAccountFile => "The saved account (account.json) is damaged or unreadable; log in again.",
        error.TypeChange => "An item's type cannot be changed.",
        error.ReadOnly => "You have read-only access to this item in its organization: only its folder and favorite can change.",
        error.Conflict => "The item was changed elsewhere after this edit was started; reload it and edit again.",
        error.BadCipher => "The server's copy of the item cannot be read.",
        error.BadDraft => p(buf, "Invalid item: {s}.", .{edit.bad_draft_reason}),
        error.InvalidTotp => "The item's authenticator key (TOTP) is not valid.",
        error.EmptyName => "The name is required.",
        error.NameTooLong => p(buf, "The name is too long (at most {d} bytes).", .{max_folder_name}),
        error.BadCallback => "The browser's answer is not a valid two-step login callback.",
        error.SyntaxError, error.UnexpectedEndOfInput, error.DuplicateField, error.UnexpectedToken, error.InvalidNumber, error.InvalidCharacter, error.InvalidEnumTag, error.Overflow => p(buf, "The input is not valid ({s}).", .{inputReason(e)}),
        error.StreamTooLong => "The input is too large.",
        error.OutOfMemory => "Out of memory.",
        error.AccessDenied, error.PermissionDenied => "Permission denied for the app's data folder.",
        error.NotDir => "The app's data folder path is not a folder.",
        error.FileNotFound => "A file of the app's data folder is missing.",
        error.BadPathName => "The app's data folder path is not valid.",
        else => p(buf, "Unexpected error ({t}).", .{e}),
    };
}

fn inputReason(e: anyerror) []const u8 {
    return switch (e) {
        error.UnexpectedEndOfInput => "empty or cut short",
        error.DuplicateField => "a key appears twice",
        error.Overflow => "a number is out of range",
        else => "not well-formed JSON",
    };
}
