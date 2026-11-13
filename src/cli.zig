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
//!   bwcui edit <id> [--force] < draft.json   only the keys given change;
//!                                  a "revisionDate" other than the server's
//!                                  is refused unless --force
//!   bwcui delete <id> [--permanent] | restore <id>   (an item in the trash / in it)
//!   bwcui totp <id>
//!   bwcui folder-create <name>
//!   bwcui webauthn-url <server> < challenge.json
//!   bwcui parse-callback <bitwarden://…>
//!   bwcui generate [--length 5..128] [--passphrase [--words 3..20]]
//!   bwcui logout
//!
//! BWCUI_HTTP_TIMEOUT_MS (default 30000) gives up on a server silent that
//! long; BWCUI_HTTP_DEADLINE_MS (default 300000) on a request not finished
//! by then. 0 turns either off.
const std = @import("std");
const core = @import("core");
const secure = core.secure;
const vault = core.vault;
const edit = core.edit;
const jsonx = core.jsonx;

fn fail(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("bwcui: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}

/// "bwcui: <what>: <sentence>", exit 1.
fn failed(what: []const u8, e: anyerror) noreturn {
    var buf: [600]u8 = undefined;
    fail("{s}: {s}", .{ what, core.session.describeError(&buf, e) });
}

fn usage() noreturn {
    fail("usage: bwcui login|sync|dump|dump-cached|create|edit|delete|restore|totp|folder-create|generate|logout|webauthn-url|parse-callback (see README)", .{});
}

/// The value after option `args[i]`, which must be a number in [min, max].
fn optNumber(args: []const []const u8, i: *usize, min: u32, max: u32) u32 {
    const name = args[i.*];
    if (i.* + 1 >= args.len) fail("{s} needs a value", .{name});
    i.* += 1;
    const n = std.fmt.parseInt(u32, args[i.*], 10) catch fail("{s} must be a whole number from {d} to {d}, not '{s}'", .{ name, min, max, args[i.*] });
    if (n < min or n > max) fail("{s} must be from {d} to {d}, not {d}", .{ name, min, max, n });
    return n;
}

/// A millisecond count from the environment; unset or empty: null, 0: no limit.
fn envMs(env: *const std.process.Environ.Map, name: []const u8) ?u32 {
    const t = env.get(name) orelse return null;
    if (t.len == 0) return null;
    return std.fmt.parseInt(u32, t, 10) catch fail("{s} must be a whole number of milliseconds (0: no limit), not '{s}'", .{ name, t });
}

/// Everything on stdin (at most 1 MiB).
fn readStdin(io: std.Io, gpa: std.mem.Allocator) []u8 {
    var in_buf: [4096]u8 = undefined;
    var fr = std.Io.File.stdin().readerStreaming(io, &in_buf);
    return fr.interface.allocRemaining(gpa, .limited(1 << 20)) catch |e| switch (e) {
        error.StreamTooLong => fail("the input on stdin is larger than 1 MiB", .{}),
        else => failed("reading stdin", e),
    };
}

/// An item whose passwords the organization hides from this member: the
/// values `dump` gave as null (secret values, hidden custom fields) stay as
/// they are; JSON that sets or removes one of them is refused.
fn keepHidden(a: std.mem.Allocator, v: *vault.Vault, c: *const vault.Cipher, d: *edit.Draft, id: []const u8) void {
    for (vault.FieldKind.forType(c.kind)) |fk| if (fk.info().secret and d.has(fk)) {
        if (!d.givenNull(fk))
            fail("edit: the passwords of item {s} are hidden from you; the JSON may not set {s}.{s} (null keeps it)", .{ id, fk.info().obj, fk.info().key });
        d.values[@intFromEnum(fk)] = null;
    };
    const fields = d.custom orelse return;
    // the i-th hidden field of the JSON is the item's i-th, by name, with
    // the null `dump` gave; its value is the item's own
    const out = a.dupe(edit.CustomDraft, fields) catch fail("out of memory", .{});
    var hi: usize = 0;
    for (out) |*f| {
        if (f.type != .hidden) continue;
        const why = "edit: the passwords of item {s} are hidden from you; the JSON may not add, change or remove its hidden fields (keep them as dump gives them)";
        if (!f.value_null) fail(why, .{id});
        var seen: usize = 0;
        var match: ?*const vault.CustomField = null;
        for (c.custom) |*cf| if (cf.type == .hidden) {
            if (seen == hi) {
                match = cf;
                break;
            }
            seen += 1;
        };
        const cf = match orelse fail(why, .{id});
        const name = if (cf.name) |n| (v.decryptValue(a, c, n) catch fail(why, .{id})) else "";
        if (!std.mem.eql(u8, name, f.name)) fail(why, .{id});
        f.value = if (cf.value) |val| (v.decryptValue(a, c, val) catch fail(why, .{id})) else "";
        f.value_null = false;
        hi += 1;
    }
    var have: usize = 0;
    for (c.custom) |cf| {
        if (cf.type == .hidden) have += 1;
    }
    if (hi != have) fail("edit: the passwords of item {s} are hidden from you; the JSON may not add, change or remove its hidden fields (keep them as dump gives them)", .{id});
    d.custom = out;
}

pub fn main(init: std.process.Init) !void {
    secure.hardenProcess();
    const gpa = secure.allocator;
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len < 2) usage();
    const cmd = args[1];

    // streaming: a file opened for appending (`>>`) is appended to
    var out_buf: [64 * 1024]u8 = undefined;
    var fw = std.Io.File.stdout().writerStreaming(io, &out_buf);
    const out = &fw.interface;
    defer out.flush() catch {};

    const env = init.environ_map;

    // needs no account, no data folder and no network
    if (std.mem.eql(u8, cmd, "generate")) {
        var buf: [512]u8 = undefined;
        var length: u32 = 20;
        var words: u32 = 6;
        var phrase = false;
        var i: usize = 2;
        while (i < args.len) : (i += 1) {
            if (std.mem.eql(u8, args[i], "--length")) {
                length = optNumber(args, &i, 5, 128);
            } else if (std.mem.eql(u8, args[i], "--passphrase")) {
                phrase = true;
            } else if (std.mem.eql(u8, args[i], "--words")) {
                words = optNumber(args, &i, 3, 20);
            } else fail("generate: unknown option {s} (usage: bwcui generate [--length 5..128] [--passphrase [--words 3..20]])", .{args[i]});
        }
        if (phrase) {
            const w = core.generator.Words.init();
            try out.print("{s}\n", .{core.generator.passphrase(&w, .{ .words = words }, &buf)});
        } else {
            try out.print("{s}\n", .{core.generator.password(.{ .length = length }, &buf)});
        }
        return;
    }

    // an empty BWCUI_HOME is how shells say "not set"
    const home_override = if (env.get("BWCUI_HOME")) |h| (if (h.len == 0) null else h) else null;
    var store = core.store.Store.open(gpa, io, home_override, env.get("HOME") orelse "/tmp") catch |e| {
        var buf: [600]u8 = undefined;
        fail("cannot use the data folder {s}: {s}", .{ home_override orelse "~/Library/Application Support/BitwardenCUI", core.session.describeError(&buf, e) });
    };
    defer store.close();
    var s = core.session.Session.init(gpa, io, &store) catch |e| failed("starting", e);
    defer s.deinit();
    if (envMs(env, "BWCUI_HTTP_TIMEOUT_MS")) |t| s.http.timeout_ms = t;
    if (envMs(env, "BWCUI_HTTP_DEADLINE_MS")) |t| s.http.deadline_ms = t;

    const password = env.get("BWCUI_PASSWORD");

    if (std.mem.eql(u8, cmd, "login")) {
        if (args.len < 4) fail("usage: bwcui login <server> <email> [--method N --code C]", .{});
        var tf: ?core.api.TwoFactorInput = null;
        var i: usize = 4;
        var method: ?core.api.TwoFactorProvider = null;
        var code: ?[]const u8 = null;
        while (i < args.len) : (i += 1) {
            if (std.mem.eql(u8, args[i], "--method")) {
                const n = optNumber(args, &i, 0, 255);
                const p: core.api.TwoFactorProvider = @enumFromInt(@as(u8, @intCast(n)));
                if (!p.supported())
                    fail("--method must be 0 (authenticator app), 1 (email), 2 (Duo), 3 (YubiKey OTP), 6 (Duo, organization) or 7 (WebAuthn; the token from parse-callback), not {d}", .{n});
                method = p;
            } else if (std.mem.eql(u8, args[i], "--code")) {
                if (i + 1 >= args.len) fail("--code needs a value", .{});
                i += 1;
                code = args[i];
            } else fail("login: unknown option {s}", .{args[i]});
        }
        if (code) |c| {
            tf = .{ .provider = method orelse .authenticator, .token = c, .remember = false };
        } else if (method != null) fail("--method needs --code", .{});
        const pw = password orelse fail("set BWCUI_PASSWORD", .{});
        const r = s.login(args[2], args[3], pw, tf) catch |e| failed("login failed", e);
        switch (r) {
            .ok => {
                s.sync() catch |e| failed("logged in, but sync failed", e);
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
            .failed => |m| fail("login failed: {s}", .{m}),
        }
        return;
    }

    if (std.mem.eql(u8, cmd, "webauthn-url")) {
        // connector URL for a provider-7 challenge given on stdin (tests)
        if (args.len < 3) fail("usage: bwcui webauthn-url <server> < challenge.json", .{});
        const ch = readStdin(io, arena);
        const url = core.twofactor.webauthnUrl(gpa, args[2], std.mem.trim(u8, ch, " \t\r\n")) catch |e| failed("webauthn-url", e);
        defer gpa.free(url);
        try out.print("{s}\n", .{url});
        return;
    }

    if (std.mem.eql(u8, cmd, "parse-callback")) {
        // turn a bitwarden://… browser-session URL into a twoFactorToken
        if (args.len < 3) fail("usage: bwcui parse-callback <url>", .{});
        const r = core.twofactor.parseCallback(gpa, args[2]) catch |e| failed("parse-callback", e);
        switch (r) {
            .token => |t| {
                defer gpa.free(t);
                try out.print("{s}\n", .{t});
            },
            .failed => |m| fail("the connector reported: {s}", .{m}),
        }
        return;
    }

    if (std.mem.eql(u8, cmd, "logout")) {
        s.logout();
        return;
    }

    const known = [_][]const u8{ "sync", "dump", "dump-cached", "totp", "create", "edit", "delete", "restore", "folder-create" };
    for (known) |k| {
        if (std.mem.eql(u8, cmd, k)) break;
    } else fail("unknown command {s}", .{cmd});

    // an item draft is checked before anything is unlocked or sent
    var da: std.heap.ArenaAllocator = .init(gpa);
    defer da.deinit();
    var draft_json: ?std.json.Value = null;
    var draft_text: []u8 = &.{};
    defer secure.free(gpa, draft_text);
    var force = false;
    if (std.mem.eql(u8, cmd, "create") or std.mem.eql(u8, cmd, "edit")) {
        if (cmd[0] == 'e') {
            if (args.len < 3) fail("usage: bwcui edit <id> [--force] < item.json", .{});
            for (args[3..]) |a| {
                if (std.mem.eql(u8, a, "--force")) force = true else fail("edit: unknown option {s}", .{a});
            }
        }
        draft_text = readStdin(io, gpa);
        draft_json = std.json.parseFromSliceLeaky(std.json.Value, da.allocator(), draft_text, .{}) catch |e| failed("the item JSON on stdin", e);
        _ = edit.draftFromJson(da.allocator(), draft_json.?) catch |e| failed("the item JSON on stdin", e);
    }
    var permanent = false;
    if (std.mem.eql(u8, cmd, "delete") or std.mem.eql(u8, cmd, "restore") or std.mem.eql(u8, cmd, "totp")) {
        const use = if (cmd[0] == 'd') "usage: bwcui delete <id> [--permanent]" else if (cmd[0] == 'r') "usage: bwcui restore <id>" else "usage: bwcui totp <id>";
        if (args.len < 3) fail("{s}", .{use});
        for (args[3..]) |a| {
            if (cmd[0] == 'd' and std.mem.eql(u8, a, "--permanent")) permanent = true else fail("{s}: unknown option {s} ({s})", .{ cmd, a, use });
        }
    }
    if (std.mem.eql(u8, cmd, "folder-create")) {
        if (args.len < 3) fail("usage: bwcui folder-create <name>", .{});
        _ = core.session.folderName(args[2]) catch |e| failed("folder-create", e);
    }

    // everything else needs an unlocked vault
    if (s.account_error) |e| failed("cannot read the saved account", e);
    if (!s.hasAccount()) fail("not logged in (bwcui login <server> <email>)", .{});
    const pw = password orelse fail("set BWCUI_PASSWORD", .{});
    s.unlock(pw) catch |e| failed("unlock failed", e);
    if (s.vault == null or !std.mem.eql(u8, cmd, "dump-cached")) {
        s.sync() catch |e| failed("sync failed", e);
    }
    const v = &s.vault.?;

    if (std.mem.eql(u8, cmd, "sync")) {
        try out.print("{d} items, {d} folders, {d} collections, {d} organizations, {d} decryption errors\n", .{ v.ciphers.len, v.folders.len, v.collections.len, v.orgs.len, v.errors });
    } else if (std.mem.eql(u8, cmd, "dump") or std.mem.eql(u8, cmd, "dump-cached")) {
        try dump(gpa, v, out);
    } else if (std.mem.eql(u8, cmd, "totp")) {
        const c = v.findCipher(args[2]) orelse fail("no item {s}", .{args[2]});
        if (!c.view_password) fail("totp: item {s} is in a collection whose passwords are hidden from you", .{args[2]});
        const seed = (v.decryptField(gpa, c, .totp) catch |e| failed("totp", e)) orelse fail("item has no TOTP", .{});
        defer secure.free(gpa, seed);
        var p = core.totp.parse(gpa, seed) catch |e| failed("totp", e);
        defer p.deinit(gpa);
        var buf: [10]u8 = undefined;
        try out.print("{s}\n", .{core.totp.code(&p, core.session.unixNow(), &buf)});
    } else if (std.mem.eql(u8, cmd, "create")) {
        const d = try edit.draftFromJson(da.allocator(), draft_json.?);
        const parsed = draft_json.?;
        const org = jsonx.strNonEmpty(parsed, "organizationId");
        var cols: std.ArrayList([]const u8) = .empty;
        for (jsonx.array(parsed, "collectionIds")) |cv| if (cv == .string) try cols.append(da.allocator(), cv.string);
        const id = s.createCipher(&d, org, cols.items) catch |e| failed("create failed", e);
        defer gpa.free(id);
        try out.print("{s}\n", .{id});
    } else if (std.mem.eql(u8, cmd, "edit")) {
        var d = try edit.draftFromJson(da.allocator(), draft_json.?);
        const c = v.findCipher(args[2]) orelse fail("no item {s}", .{args[2]});
        if (c.deleted) fail("edit: item {s} is in the trash; restore it first", .{args[2]});
        if (!d.kind_given) {
            // no "type": read the values as the item's own type
            var obj = draft_json.?.object;
            try obj.put(da.allocator(), "type", .{ .integer = @intFromEnum(c.kind) });
            d = edit.draftFromJson(da.allocator(), .{ .object = obj }) catch |e| failed("the item JSON on stdin", e);
        }
        if (!c.view_password) keepHidden(da.allocator(), v, c, &d, args[2]);
        if (force) d.expected_revision = null;
        const done = s.updateCipher(args[2], &d) catch |e| switch (e) {
            error.ReadOnly => fail("edit: you have read-only access to item {s} in its organization; only its folder and favorite can change", .{args[2]}),
            else => failed("edit failed", e),
        };
        if (done == .unchanged) std.debug.print("bwcui: edit: the JSON changes nothing; the item is left as it is\n", .{});
    } else if (std.mem.eql(u8, cmd, "delete")) {
        const c = v.findCipher(args[2]) orelse fail("no item {s}", .{args[2]});
        if (c.deleted and !permanent) fail("delete: item {s} is already in the trash (--permanent deletes it for good)", .{args[2]});
        if (!c.can_delete) fail("delete: you have read-only access to item {s} in its organization", .{args[2]});
        s.deleteCipher(args[2], permanent) catch |e| failed("delete failed", e);
    } else if (std.mem.eql(u8, cmd, "restore")) {
        const c = v.findCipher(args[2]) orelse fail("no item {s}", .{args[2]});
        if (!c.deleted) fail("restore: item {s} is not in the trash", .{args[2]});
        if (!c.can_restore) fail("restore: you have read-only access to item {s} in its organization", .{args[2]});
        s.restoreCipher(args[2]) catch |e| failed("restore failed", e);
    } else if (std.mem.eql(u8, cmd, "folder-create")) {
        const fid = s.createFolder(args[2]) catch |e| failed("folder-create failed", e);
        defer gpa.free(fid);
        try out.print("{s}\n", .{fid});
    }
}

/// Decrypt everything and print it in the shape of `bw list items`.
fn dump(gpa: std.mem.Allocator, v: *vault.Vault, out: *std.Io.Writer) !void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var items = std.json.Array.init(a);
    for (v.ciphers) |*c| try items.append(try v.itemJson(a, c));
    try std.json.Stringify.value(std.json.Value{ .array = items }, .{ .whitespace = .indent_2 }, out);
    try out.writeByte('\n');
}
