//! bwcui — headless companion of the GUI, built from the same core.
//!
//! Used by the end-to-end tests (oracle diffs against the official `bw` CLI)
//! and handy for scripting. The master password comes from $BWCUI_PASSWORD
//! (never from argv, which other processes can read).
//!
//!   bwcui login <server> <email> [--method N --code C]
//!   bwcui sync
//!   bwcui dump                     all items, decrypted, as `bw list items` JSON
//!   bwcui create < draft.json      prints the new id
//!   bwcui edit <id> < draft.json
//!   bwcui delete <id> [--permanent] | restore <id>
//!   bwcui totp <id>
//!   bwcui folder-create <name>
//!   bwcui webauthn-url <server> < challenge.json
//!   bwcui parse-callback <bitwarden://…>
//!   bwcui generate [--length N] [--passphrase [--words N]]
//!   bwcui logout
const std = @import("std");
const core = @import("core");
const secure = core.secure;
const vault = core.vault;
const edit = core.edit;
const jsonx = core.jsonx;

/// The server's message, or macOS's reason for rejecting its certificate.
fn detail(e: anyerror) []const u8 {
    if (e == error.CertificateNotTrusted) return core.trust.lastFailure();
    return core.session.Session.lastError();
}

fn fail(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("bwcui: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}

pub fn main(init: std.process.Init) !void {
    secure.hardenProcess();
    const gpa = secure.allocator;
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len < 2) fail("usage: bwcui <command> (see src/cli.zig)", .{});
    const cmd = args[1];

    var out_buf: [64 * 1024]u8 = undefined;
    var fw = std.Io.File.stdout().writer(io, &out_buf);
    const out = &fw.interface;
    defer out.flush() catch {};

    const env = init.environ_map;
    var store = try core.store.Store.open(gpa, io, env.get("BWCUI_HOME"), env.get("HOME") orelse "/tmp");
    defer store.close();
    var s = try core.session.Session.init(gpa, io, &store);
    defer s.deinit();

    const password = env.get("BWCUI_PASSWORD");

    if (std.mem.eql(u8, cmd, "generate")) {
        var buf: [512]u8 = undefined;
        var length: u32 = 20;
        var words: u32 = 6;
        var phrase = false;
        var i: usize = 2;
        while (i < args.len) : (i += 1) {
            if (std.mem.eql(u8, args[i], "--length") and i + 1 < args.len) {
                i += 1;
                length = try std.fmt.parseInt(u32, args[i], 10);
            } else if (std.mem.eql(u8, args[i], "--passphrase")) {
                phrase = true;
            } else if (std.mem.eql(u8, args[i], "--words") and i + 1 < args.len) {
                i += 1;
                words = try std.fmt.parseInt(u32, args[i], 10);
            }
        }
        if (phrase) {
            const w = core.generator.Words.init();
            try out.print("{s}\n", .{core.generator.passphrase(&w, .{ .words = words }, &buf)});
        } else {
            try out.print("{s}\n", .{core.generator.password(.{ .length = length }, &buf)});
        }
        return;
    }

    if (std.mem.eql(u8, cmd, "login")) {
        if (args.len < 4) fail("usage: bwcui login <server> <email> [--method N --code C]", .{});
        const pw = password orelse fail("set BWCUI_PASSWORD", .{});
        var tf: ?core.api.TwoFactorInput = null;
        var i: usize = 4;
        var method: u8 = 0;
        var code: ?[]const u8 = null;
        while (i < args.len) : (i += 1) {
            if (std.mem.eql(u8, args[i], "--method") and i + 1 < args.len) {
                i += 1;
                method = try std.fmt.parseInt(u8, args[i], 10);
            } else if (std.mem.eql(u8, args[i], "--code") and i + 1 < args.len) {
                i += 1;
                code = args[i];
            }
        }
        if (code) |c| tf = .{ .provider = @enumFromInt(method), .token = c, .remember = false };
        const r = s.login(args[2], args[3], pw, tf) catch |e| fail("login failed: {t} {s}", .{ e, detail(e) });
        switch (r) {
            .ok => {
                s.sync() catch |e| fail("logged in, but sync failed: {t} {s}", .{ e, detail(e) });
                const v = s.vault.?;
                try out.print("logged in as {s}: {d} items, {d} folders, {d} organizations\n", .{ v.email, v.ciphers.len, v.folders.len, v.orgs.len });
            },
            .two_factor => |t_| {
                var t = t_;
                defer t.deinit(gpa);
                try out.print("two-step login required; providers:", .{});
                for (t.providers[0..t.count]) |p| try out.print(" {d}={s}", .{ @intFromEnum(p), p.label() });
                try out.print("\n", .{});
                // the provider parameters (WebAuthn challenge, Duo AuthUrl), one per line
                for (t.providers[0..t.count], t.data[0..t.count]) |p, d| {
                    try out.print("provider {d}: {s}\n", .{ @intFromEnum(p), d orelse "null" });
                    if (p == .webauthn) if (d) |dj| {
                        const url = try core.twofactor.webauthnUrl(gpa, args[2], dj);
                        defer gpa.free(url);
                        try out.print("webauthn-url: {s}\n", .{url});
                    };
                }
                out.flush() catch {};
                std.process.exit(2);
            },
            .failed => |m| fail("{s}", .{m}),
        }
        return;
    }

    if (std.mem.eql(u8, cmd, "webauthn-url")) {
        // connector URL for a provider-7 challenge given on stdin (tests)
        if (args.len < 3) fail("usage: bwcui webauthn-url <server> < challenge.json", .{});
        var in_buf: [4096]u8 = undefined;
        var fr = std.Io.File.stdin().reader(io, &in_buf);
        const ch = try fr.interface.allocRemaining(arena, .limited(1 << 20));
        const url = try core.twofactor.webauthnUrl(gpa, args[2], std.mem.trim(u8, ch, " \t\r\n"));
        defer gpa.free(url);
        try out.print("{s}\n", .{url});
        return;
    }

    if (std.mem.eql(u8, cmd, "parse-callback")) {
        // turn a bitwarden://… browser-session URL into a twoFactorToken
        if (args.len < 3) fail("usage: bwcui parse-callback <url>", .{});
        const r = core.twofactor.parseCallback(gpa, args[2]) catch |e| fail("bad callback: {t}", .{e});
        switch (r) {
            .token => |t| {
                defer gpa.free(t);
                try out.print("{s}\n", .{t});
            },
            .failed => |m| fail("connector reported: {s}", .{m}),
        }
        return;
    }

    if (std.mem.eql(u8, cmd, "logout")) {
        s.logout();
        return;
    }

    // everything else needs an unlocked vault
    if (!s.hasAccount()) fail("not logged in", .{});
    const pw = password orelse fail("set BWCUI_PASSWORD", .{});
    s.unlock(pw) catch |e| fail("unlock failed: {t}", .{e});
    if (s.vault == null or !std.mem.eql(u8, cmd, "dump-cached")) {
        s.sync() catch |e| fail("sync failed: {t} {s}", .{ e, detail(e) });
    }
    const v = &s.vault.?;

    if (std.mem.eql(u8, cmd, "sync")) {
        try out.print("{d} items, {d} folders, {d} collections, {d} organizations, {d} decryption errors\n", .{ v.ciphers.len, v.folders.len, v.collections.len, v.orgs.len, v.errors });
    } else if (std.mem.eql(u8, cmd, "dump") or std.mem.eql(u8, cmd, "dump-cached")) {
        try dump(gpa, v, out);
    } else if (std.mem.eql(u8, cmd, "totp")) {
        if (args.len < 3) fail("usage: bwcui totp <id>", .{});
        const c = v.findCipher(args[2]) orelse fail("no item {s}", .{args[2]});
        const seed = (try v.decryptField(gpa, c, .totp)) orelse fail("item has no TOTP", .{});
        defer secure.free(gpa, seed);
        var p = try core.totp.parse(gpa, seed);
        defer p.deinit(gpa);
        var buf: [10]u8 = undefined;
        try out.print("{s}\n", .{core.totp.code(&p, core.session.unixNow(), &buf)});
    } else if (std.mem.eql(u8, cmd, "create") or std.mem.eql(u8, cmd, "edit")) {
        var in_buf: [4096]u8 = undefined;
        var fr = std.Io.File.stdin().reader(io, &in_buf);
        const text = try fr.interface.allocRemaining(gpa, .limited(1 << 20));
        defer secure.free(gpa, text);
        var da: std.heap.ArenaAllocator = .init(gpa);
        defer da.deinit();
        const parsed = try std.json.parseFromSliceLeaky(std.json.Value, da.allocator(), text, .{});
        const d = try draftFromJson(da.allocator(), parsed);
        if (cmd[0] == 'c') {
            const org = jsonx.strNonEmpty(parsed, "organizationId");
            var cols: std.ArrayList([]const u8) = .empty;
            for (jsonx.array(parsed, "collectionIds")) |cv| if (cv == .string) try cols.append(da.allocator(), cv.string);
            const id = s.createCipher(&d, org, cols.items) catch |e| fail("create failed: {t} {s}", .{ e, detail(e) });
            defer gpa.free(id);
            try out.print("{s}\n", .{id});
        } else {
            if (args.len < 3) fail("usage: bwcui edit <id>", .{});
            s.updateCipher(args[2], &d) catch |e| fail("edit failed: {t} {s}", .{ e, detail(e) });
        }
    } else if (std.mem.eql(u8, cmd, "delete")) {
        if (args.len < 3) fail("usage: bwcui delete <id> [--permanent]", .{});
        const perm = args.len > 3 and std.mem.eql(u8, args[3], "--permanent");
        s.deleteCipher(args[2], perm) catch |e| fail("delete failed: {t} {s}", .{ e, detail(e) });
    } else if (std.mem.eql(u8, cmd, "restore")) {
        if (args.len < 3) fail("usage: bwcui restore <id>", .{});
        s.restoreCipher(args[2]) catch |e| fail("restore failed: {t} {s}", .{ e, detail(e) });
    } else if (std.mem.eql(u8, cmd, "folder-create")) {
        if (args.len < 3) fail("usage: bwcui folder-create <name>", .{});
        s.createFolder(args[2]) catch |e| fail("folder create failed: {t} {s}", .{ e, detail(e) });
    } else {
        fail("unknown command {s}", .{cmd});
    }
}

/// Draft from `bw`-style item JSON (the shape `bw get template item` uses).
fn draftFromJson(a: std.mem.Allocator, j: std.json.Value) !edit.Draft {
    var d: edit.Draft = .{
        .kind = @enumFromInt(@as(u8, @intCast(jsonx.int(j, "type") orelse 1))),
        .name = jsonx.str(j, "name") orelse "",
        .notes = jsonx.str(j, "notes") orelse "",
        .folder_id = jsonx.strNonEmpty(j, "folderId"),
        .favorite = jsonx.boolean(j, "favorite") orelse false,
        .reprompt = (jsonx.int(j, "reprompt") orelse 0) == 1,
    };
    for (vault.FieldKind.forType(d.kind)) |fk| {
        const fi = fk.info();
        const obj = jsonx.object(j, fi.obj) orelse continue;
        if (jsonx.str(obj, fi.key)) |val| d.set(fk, val);
    }
    if (jsonx.object(j, "login")) |l| {
        var uris: std.ArrayList(edit.UriDraft) = .empty;
        for (jsonx.array(l, "uris")) |u| {
            const m = jsonx.int(u, "match");
            try uris.append(a, .{ .uri = jsonx.str(u, "uri") orelse "", .match = if (m) |x| @intCast(x) else null });
        }
        d.uris = uris.items;
    }
    var fields: std.ArrayList(edit.CustomDraft) = .empty;
    for (jsonx.array(j, "fields")) |f| {
        const lid = jsonx.int(f, "linkedId");
        try fields.append(a, .{
            .name = jsonx.str(f, "name") orelse "",
            .value = jsonx.str(f, "value") orelse "",
            .type = @enumFromInt(@as(u8, @intCast(jsonx.int(f, "type") orelse 0))),
            .linked_id = if (lid) |x| @intCast(x) else null,
        });
    }
    d.custom = fields.items;
    return d;
}

/// Decrypt everything and print it in the shape of `bw list items`.
fn dump(gpa: std.mem.Allocator, v: *vault.Vault, out: *std.Io.Writer) !void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var items = std.json.Array.init(a);
    for (v.ciphers) |*c| {
        var o = std.json.ObjectMap.empty;
        try o.put(a, "id", .{ .string = c.id });
        try o.put(a, "organizationId", if (c.organization_id) |x| .{ .string = x } else .null);
        try o.put(a, "folderId", if (c.folder_id) |x| .{ .string = x } else .null);
        try o.put(a, "type", .{ .integer = @intFromEnum(c.kind) });
        try o.put(a, "reprompt", .{ .integer = @intFromBool(c.reprompt) });
        try o.put(a, "name", .{ .string = c.plain_name });
        try o.put(a, "notes", if (c.notes) |n| .{ .string = try v.decryptValue(a, c, n) } else .null);
        try o.put(a, "favorite", .{ .bool = c.favorite });
        try o.put(a, "deleted", .{ .bool = c.deleted });
        if (c.kind == .login or c.kind == .card or c.kind == .identity or c.kind == .ssh_key) {
            var sub = std.json.ObjectMap.empty;
            for (vault.FieldKind.forType(c.kind)) |fk| {
                const val = try v.decryptField(a, c, fk);
                try sub.put(a, fk.info().key, if (val) |x| .{ .string = x } else .null);
            }
            if (c.kind == .login) {
                var uris = std.json.Array.init(a);
                for (c.uris) |u| {
                    var uo = std.json.ObjectMap.empty;
                    try uo.put(a, "match", if (u.match) |m| .{ .integer = m } else .null);
                    try uo.put(a, "uri", .{ .string = u.plain });
                    try uris.append(.{ .object = uo });
                }
                try sub.put(a, "uris", .{ .array = uris });
                try sub.put(a, "passkeys", .{ .integer = c.passkeys });
            }
            try o.put(a, vault.FieldKind.forType(c.kind)[0].info().obj, .{ .object = sub });
        }
        var fields = std.json.Array.init(a);
        for (c.custom) |f| {
            var fo = std.json.ObjectMap.empty;
            try fo.put(a, "name", if (f.name) |n| .{ .string = try v.decryptValue(a, c, n) } else .null);
            try fo.put(a, "value", if (f.value) |n| .{ .string = try v.decryptValue(a, c, n) } else .null);
            try fo.put(a, "type", .{ .integer = @intFromEnum(f.type) });
            try fo.put(a, "linkedId", if (f.linked_id) |l| .{ .integer = l } else .null);
            try fields.append(.{ .object = fo });
        }
        try o.put(a, "fields", .{ .array = fields });
        var hist = std.json.Array.init(a);
        for (c.history) |h| {
            var ho = std.json.ObjectMap.empty;
            try ho.put(a, "lastUsedDate", .{ .string = h.last_used });
            try ho.put(a, "password", .{ .string = try v.decryptValue(a, c, h.password) });
            try hist.append(.{ .object = ho });
        }
        try o.put(a, "passwordHistory", .{ .array = hist });
        var cols = std.json.Array.init(a);
        for (c.collection_ids) |id| try cols.append(.{ .string = id });
        try o.put(a, "collectionIds", .{ .array = cols });
        try o.put(a, "revisionDate", .{ .string = c.revision_date });
        try items.append(.{ .object = o });
    }
    try std.json.Stringify.value(std.json.Value{ .array = items }, .{ .whitespace = .indent_2 }, out);
    try out.writeByte('\n');
}
