//! On-disk state, all files 0600 in a 0700 directory:
//!
//! - device.json   — this installation's device identifier (survives logout)
//! - account.json  — server, email, KDF, the protected user key (encrypted
//!                   with the master key, as the server stores it), the
//!                   protected RSA private key, and the refresh token
//!                   encrypted with the user key. Nothing in it is usable
//!                   without the master password.
//! - vault.json    — the last /api/sync response (field values encrypted,
//!                   as on the server); lets the app unlock offline.
//! - settings.json — UI preferences.
const std = @import("std");
const secure = @import("secure.zig");
const crypto = @import("crypto.zig");
const jsonx = @import("jsonx.zig");

pub const Store = struct {
    io: std.Io,
    dir: std.Io.Dir,
    path: []u8,
    gpa: std.mem.Allocator,

    /// `$BWCUI_HOME`, else ~/Library/Application Support/BitwardenCUI.
    pub fn open(gpa: std.mem.Allocator, io: std.Io, home_override: ?[]const u8, home: []const u8) !Store {
        const path = if (home_override) |h|
            try gpa.dupe(u8, h)
        else
            try std.fmt.allocPrint(gpa, "{s}/Library/Application Support/BitwardenCUI", .{home});
        errdefer gpa.free(path);
        const cwd = std.Io.Dir.cwd();
        cwd.createDirPath(io, path) catch |e| switch (e) {
            error.PathAlreadyExists => {},
            else => return e,
        };
        var zbuf: [1024]u8 = undefined;
        if (path.len < zbuf.len) {
            @memcpy(zbuf[0..path.len], path);
            zbuf[path.len] = 0;
            _ = std.c.chmod(zbuf[0..path.len :0], 0o700);
        }
        const dir = try cwd.openDir(io, path, .{ .iterate = true });
        var self: Store = .{ .io = io, .dir = dir, .path = path, .gpa = gpa };
        self.sweepTemps();
        return self;
    }

    pub fn close(self: *Store) void {
        self.dir.close(self.io);
        self.gpa.free(self.path);
    }

    /// Atomic write, mode 0600: a temp file of its own (another process or
    /// thread may write the same file at the same time: the app and the CLI
    /// share a home), then a rename over the target. The last rename wins;
    /// the file is always one writer's complete data.
    pub fn write(self: *Store, name: []const u8, data: []const u8) !void {
        var rnd: [8]u8 = undefined;
        crypto.randomBytes(&rnd);
        var tmp_buf: [128]u8 = undefined;
        const tmp = try std.fmt.bufPrint(&tmp_buf, ".{s}.{x}.tmp", .{ name, rnd });
        try self.dir.writeFile(self.io, .{ .sub_path = tmp, .data = data, .flags = .{ .permissions = .fromMode(0o600), .exclusive = true } });
        self.dir.rename(tmp, self.dir, name, self.io) catch |e| {
            self.dir.deleteFile(self.io, tmp) catch {};
            return e;
        };
    }

    /// Temp files a killed process left behind (older than a minute, so a
    /// write in progress elsewhere is left alone).
    fn sweepTemps(self: *Store) void {
        var it = self.dir.iterate();
        const now = std.Io.Clock.real.now(self.io).toSeconds();
        while (it.next(self.io) catch null) |e| {
            if (e.kind != .file or e.name.len == 0 or e.name[0] != '.' or !std.mem.endsWith(u8, e.name, ".tmp")) continue;
            const st = self.dir.statFile(self.io, e.name, .{}) catch continue;
            if (now - st.mtime.toSeconds() > 60) self.dir.deleteFile(self.io, e.name) catch {};
        }
    }

    /// Read a file; null if it does not exist.
    pub fn read(self: *Store, gpa: std.mem.Allocator, name: []const u8) !?[]u8 {
        return self.dir.readFileAlloc(self.io, name, gpa, .limited(256 * 1024 * 1024)) catch |e| switch (e) {
            error.FileNotFound => null,
            else => e,
        };
    }

    pub fn delete(self: *Store, name: []const u8) void {
        self.dir.deleteFile(self.io, name) catch {};
    }

    /// The device identifier, created once.
    pub fn deviceId(self: *Store, out: *[36]u8) !void {
        if (try self.read(self.gpa, "device.json")) |data| {
            defer self.gpa.free(data);
            const p = std.json.parseFromSlice(std.json.Value, self.gpa, data, .{}) catch null;
            if (p) |pp| {
                defer pp.deinit();
                if (jsonx.str(pp.value, "deviceId")) |id| if (id.len == 36) {
                    @memcpy(out, id);
                    return;
                };
            }
        }
        uuid4(out);
        const body = try std.json.Stringify.valueAlloc(self.gpa, .{ .deviceId = out[0..] }, .{});
        defer self.gpa.free(body);
        try self.write("device.json", body);
    }
};

pub fn uuid4(out: *[36]u8) void {
    var b: [16]u8 = undefined;
    crypto.randomBytes(&b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    const hex = "0123456789abcdef";
    var o: usize = 0;
    for (b, 0..) |x, i| {
        if (i == 4 or i == 6 or i == 8 or i == 10) {
            out[o] = '-';
            o += 1;
        }
        out[o] = hex[x >> 4];
        out[o + 1] = hex[x & 15];
        o += 2;
    }
}

/// What account.json holds. All strings are owned by `arena`.
pub const Account = struct {
    server: []const u8,
    email: []const u8,
    user_id: []const u8,
    kdf: crypto.Kdf,
    protected_user_key: []const u8,
    protected_private_key: ?[]const u8,
    refresh_token_enc: []const u8,
    two_factor_remember_enc: ?[]const u8,

    pub fn save(self: *const Account, store: *Store) !void {
        const gpa = store.gpa;
        const K = struct { type: u8, iterations: u32, memory: ?u32, parallelism: ?u32 };
        const kdf: K = switch (self.kdf) {
            .pbkdf2 => |p| .{ .type = 0, .iterations = p.iterations, .memory = null, .parallelism = null },
            .argon2id => |a| .{ .type = 1, .iterations = a.iterations, .memory = a.memory_mib, .parallelism = a.parallelism },
        };
        const body = try std.json.Stringify.valueAlloc(gpa, .{
            .version = 1,
            .server = self.server,
            .email = self.email,
            .userId = self.user_id,
            .kdf = kdf,
            .protectedUserKey = self.protected_user_key,
            .protectedPrivateKey = self.protected_private_key,
            .refreshToken = self.refresh_token_enc,
            .twoFactorRemember = self.two_factor_remember_enc,
        }, .{ .whitespace = .indent_2 });
        defer gpa.free(body);
        try store.write("account.json", body);
    }

    pub fn load(arena: std.mem.Allocator, store: *Store) !?Account {
        const data = (store.read(arena, "account.json") catch return error.BadAccountFile) orelse return null;
        const p = std.json.parseFromSliceLeaky(std.json.Value, arena, data, .{}) catch return error.BadAccountFile;
        if (p != .object) return error.BadAccountFile;
        const k = jsonx.object(p, "kdf") orelse return error.BadAccountFile;
        const kdf = crypto.Kdf.fromServer(jsonx.int(k, "type") orelse 0, jsonx.int(k, "iterations"), jsonx.int(k, "memory"), jsonx.int(k, "parallelism")) catch return error.BadAccountFile;
        return .{
            .server = jsonx.str(p, "server") orelse return error.BadAccountFile,
            .email = jsonx.str(p, "email") orelse return error.BadAccountFile,
            .user_id = jsonx.str(p, "userId") orelse "",
            .kdf = kdf,
            .protected_user_key = jsonx.str(p, "protectedUserKey") orelse return error.BadAccountFile,
            .protected_private_key = jsonx.strNonEmpty(p, "protectedPrivateKey"),
            .refresh_token_enc = jsonx.str(p, "refreshToken") orelse return error.BadAccountFile,
            .two_factor_remember_enc = jsonx.strNonEmpty(p, "twoFactorRemember"),
        };
    }
};

pub const Theme = enum(u8) { system = 0, light = 1, dark = 2 };
pub const Renderer = enum(u8) { software = 0, opengl = 1 };

pub const Settings = struct {
    /// Lock after this many minutes of inactivity; 0 = never.
    lock_minutes: u32 = 15,
    /// Clear a copied secret from the clipboard after N seconds; 0 = never.
    clipboard_seconds: u32 = 30,
    lock_on_sleep: bool = true,
    theme: Theme = .system,
    /// CUI renderer: the software one uses the least memory (no GPU context).
    renderer: Renderer = .software,
    /// Last server URL typed on the login screen.
    last_server: [256]u8 = @splat(0),
    last_email: [256]u8 = @splat(0),

    pub fn save(self: *const Settings, store: *Store) !void {
        const gpa = store.gpa;
        const body = try std.json.Stringify.valueAlloc(gpa, .{
            .lockMinutes = self.lock_minutes,
            .clipboardSeconds = self.clipboard_seconds,
            .lockOnSleep = self.lock_on_sleep,
            .theme = @intFromEnum(self.theme),
            .renderer = @intFromEnum(self.renderer),
            .lastServer = std.mem.sliceTo(&self.last_server, 0),
            .lastEmail = std.mem.sliceTo(&self.last_email, 0),
        }, .{ .whitespace = .indent_2 });
        defer gpa.free(body);
        try store.write("settings.json", body);
    }

    pub fn load(store: *Store) Settings {
        var s: Settings = .{};
        const gpa = store.gpa;
        const data = (store.read(gpa, "settings.json") catch null) orelse return s;
        defer gpa.free(data);
        const p = std.json.parseFromSlice(std.json.Value, gpa, data, .{}) catch return s;
        defer p.deinit();
        const v = p.value;
        if (jsonx.int(v, "lockMinutes")) |x| s.lock_minutes = @intCast(std.math.clamp(x, 0, 24 * 60));
        if (jsonx.int(v, "clipboardSeconds")) |x| s.clipboard_seconds = @intCast(std.math.clamp(x, 0, 3600));
        if (jsonx.boolean(v, "lockOnSleep")) |x| s.lock_on_sleep = x;
        if (jsonx.int(v, "theme")) |x| s.theme = @enumFromInt(@as(u8, @intCast(std.math.clamp(x, 0, 2))));
        if (jsonx.int(v, "renderer")) |x| s.renderer = @enumFromInt(@as(u8, @intCast(std.math.clamp(x, 0, 1))));
        if (jsonx.str(v, "lastServer")) |x| copyZ(&s.last_server, x);
        if (jsonx.str(v, "lastEmail")) |x| copyZ(&s.last_email, x);
        return s;
    }
};

pub fn copyZ(dst: []u8, src: []const u8) void {
    const n = @min(dst.len - 1, src.len);
    @memcpy(dst[0..n], src[0..n]);
    @memset(dst[n..], 0);
}

test "uuid4 format" {
    var u: [36]u8 = undefined;
    uuid4(&u);
    try std.testing.expectEqual(@as(u8, '-'), u[8]);
    try std.testing.expectEqual(@as(u8, '4'), u[14]);
}
