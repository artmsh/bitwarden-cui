//! Regression checks for the 2026-11-11 QA report (qa/reports/000-FINAL-QA-REPORT.md).
//! Each test names the finding it covers; the live-server and window parts of
//! the same findings are in tests/cli.sh, tests/e2e.sh and tests/gui-e2e.sh.
const std = @import("std");
const crypto = @import("crypto.zig");
const jsonx = @import("jsonx.zig");
const edit = @import("edit.zig");
const vault = @import("vault.zig");
const store = @import("store.zig");
const api = @import("api.zig");
const session = @import("session.zig");
const totp = @import("totp.zig");
const twofactor = @import("twofactor.zig");
const Value = std.json.Value;
const testing = std.testing;

const uid = "3c2f0d1e-0000-4000-8000-000000000001";

fn testKey(fill: u8) !crypto.SymmetricKey {
    var raw: [64]u8 = @splat(fill);
    return crypto.SymmetricKey.fromBytes(&raw);
}

fn parse(a: std.mem.Allocator, s: []const u8) !Value {
    return std.json.parseFromSliceLeaky(Value, a, s, .{});
}

fn dec(a: std.mem.Allocator, key: *const crypto.SymmetricKey, v: ?Value) ![]const u8 {
    const s = (v orelse return error.Missing);
    if (s != .string) return error.Missing;
    return crypto.decryptStr(a, key, s.string);
}

/// The cipher a create would store, with the item key it was encrypted with.
fn created(a: std.mem.Allocator, owner: *const crypto.SymmetricKey, d: *const edit.Draft) !struct { cipher: Value, key: crypto.SymmetricKey } {
    const body = try parse(a, try edit.createBody(a, owner, d, null, &.{}, uid, 0));
    const item_key = try crypto.decryptKey(a, owner, jsonx.str(body, "key").?);
    var obj = body.object;
    try obj.put(a, "id", .{ .string = "c-1" });
    try obj.put(a, "revisionDate", .{ .string = "2026-11-01T00:00:00.000Z" });
    return .{ .cipher = .{ .object = obj }, .key = item_key };
}

// ---- M3: create loses SSH key material ----

test "M3: create encrypts the SSH key material" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var owner = try testKey(7);
    var d: edit.Draft = .{ .kind = .ssh_key, .name = "deploy key" };
    d.set(.ssh_private_key, "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----");
    d.set(.ssh_public_key, "ssh-ed25519 AAAA qa@host");
    d.set(.ssh_fingerprint, "SHA256:abcdef");
    var c = try created(a, &owner, &d);
    const ssh = jsonx.object(c.cipher, "sshKey") orelse return error.NoSshKey;
    try testing.expectEqualStrings("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----", try dec(a, &c.key, jsonx.get(ssh, "privateKey")));
    try testing.expectEqualStrings("ssh-ed25519 AAAA qa@host", try dec(a, &c.key, jsonx.get(ssh, "publicKey")));
    try testing.expectEqualStrings("SHA256:abcdef", try dec(a, &c.key, jsonx.get(ssh, "keyFingerprint")));
}

// ---- M2: a partial draft erases what it does not mention ----

fn fullLogin() edit.Draft {
    var d: edit.Draft = .{ .kind = .login, .name = "victim", .notes = "keep me", .favorite = true, .reprompt = true, .folder_id = "f-1" };
    d.set(.username, "victim");
    d.set(.password, "hunter2");
    d.set(.totp, "JBSWY3DPEHPK3PXP");
    d.uris = &.{.{ .uri = "https://victim.example", .match = 0 }};
    d.custom = &.{.{ .name = "pin", .value = "1234", .type = .hidden }};
    return d;
}

test "M2: an update from a partial draft keeps every field the draft does not mention" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var owner = try testKey(7);
    const full = fullLogin();
    var c = try created(a, &owner, &full);

    const partial: edit.Draft = .{ .kind = .login, .name = "renamed" };
    const upd = try parse(a, try edit.updateBody(a, testing.allocator, &c.key, c.cipher, &partial, 0, uid));
    try testing.expectEqualStrings("renamed", try dec(a, &c.key, jsonx.get(upd, "name")));
    try testing.expectEqualStrings("keep me", try dec(a, &c.key, jsonx.get(upd, "notes")));
    const l = jsonx.object(upd, "login").?;
    try testing.expectEqualStrings("victim", try dec(a, &c.key, jsonx.get(l, "username")));
    try testing.expectEqualStrings("hunter2", try dec(a, &c.key, jsonx.get(l, "password")));
    try testing.expectEqualStrings("JBSWY3DPEHPK3PXP", try dec(a, &c.key, jsonx.get(l, "totp")));
    try testing.expectEqual(@as(usize, 1), jsonx.array(l, "uris").len);
    try testing.expectEqual(@as(usize, 1), jsonx.array(upd, "fields").len);
    try testing.expectEqual(true, jsonx.boolean(upd, "favorite").?);
    try testing.expectEqual(@as(i64, 1), jsonx.int(upd, "reprompt").?);
    try testing.expectEqualStrings("f-1", jsonx.str(upd, "folderId").?);
    // nothing changed, so nothing goes to the password history
    try testing.expectEqual(@as(usize, 0), jsonx.array(upd, "passwordHistory").len);
}

test "M2: draftFromJson tells an absent key from a cleared one" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const d = try edit.draftFromJson(a, try parse(a, "{\"type\":1,\"name\":\"renamed\",\"notes\":null,\"login\":{\"password\":\"new\"}}"));
    try testing.expectEqualStrings("renamed", d.name.?);
    try testing.expectEqualStrings("", d.notes.?); // null clears
    try testing.expectEqualStrings("new", d.values[@intFromEnum(vault.FieldKind.password)].?);
    try testing.expect(d.values[@intFromEnum(vault.FieldKind.username)] == null); // absent keeps
    try testing.expect(d.uris == null);
    try testing.expect(d.custom == null);
    try testing.expect(d.favorite == null);
    try testing.expect(!d.folder_set);
}

// ---- M8: out-of-range integers panic ----

test "M8: draftFromJson rejects out-of-range integers" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const bad = [_][]const u8{
        "{\"type\":-1,\"name\":\"x\"}",
        "{\"type\":0,\"name\":\"x\"}",
        "{\"type\":6,\"name\":\"x\"}",
        "{\"type\":256,\"name\":\"x\"}",
        "{\"type\":4294967296,\"name\":\"x\"}",
        "{\"type\":\"1\",\"name\":\"x\"}",
        "{\"type\":1,\"name\":\"x\",\"fields\":[{\"name\":\"a\",\"value\":\"b\",\"type\":-1}]}",
        "{\"type\":1,\"name\":\"x\",\"fields\":[{\"name\":\"a\",\"value\":\"b\",\"type\":4}]}",
        "{\"type\":1,\"name\":\"x\",\"fields\":[{\"name\":\"a\",\"value\":\"b\",\"type\":3,\"linkedId\":-1}]}",
        "{\"type\":1,\"name\":\"x\",\"fields\":[{\"name\":\"a\",\"value\":\"b\",\"type\":3,\"linkedId\":4294967296}]}",
        "{\"type\":1,\"name\":\"x\",\"login\":{\"uris\":[{\"uri\":\"https://x\",\"match\":-1}]}}",
        "{\"type\":1,\"name\":\"x\",\"login\":{\"uris\":[{\"uri\":\"https://x\",\"match\":6}]}}",
        "{\"type\":1,\"name\":\"x\",\"reprompt\":2}",
        "[1,2]",
    };
    for (bad) |j| {
        if (edit.draftFromJson(a, try parse(a, j))) |_| {
            std.debug.print("accepted: {s}\n", .{j});
            return error.TestUnexpectedResult;
        } else |e| try testing.expectEqual(error.BadDraft, e);
    }
    _ = try edit.draftFromJson(a, try parse(a, "{\"type\":5,\"name\":\"x\",\"reprompt\":1,\"fields\":[{\"name\":\"a\",\"value\":null,\"type\":3,\"linkedId\":101}],\"login\":null}"));
}

// ---- m4: create ignores passwordHistory ----

test "m4: create keeps the password history the draft carries" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var owner = try testKey(7);
    const d = try edit.draftFromJson(a, try parse(a,
        \\{"type":1,"name":"h","login":{"username":"u","password":"p"},
        \\ "passwordHistory":[{"password":"oldpw","lastUsedDate":"2026-01-01T00:00:00.000Z"}]}
    ));
    var c = try created(a, &owner, &d);
    const h = jsonx.array(c.cipher, "passwordHistory");
    try testing.expectEqual(@as(usize, 1), h.len);
    try testing.expectEqualStrings("oldpw", try dec(a, &c.key, jsonx.get(h[0], "password")));
    try testing.expectEqualStrings("2026-01-01T00:00:00.000Z", jsonx.str(h[0], "lastUsedDate").?);
}

// ---- m5: a stale edit silently reverts another client's write ----

test "m5: an update based on an older revision is refused" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var owner = try testKey(7);
    const full = fullLogin();
    var c = try created(a, &owner, &full);
    var d: edit.Draft = .{ .kind = .login, .name = "stale", .expected_revision = "2026-10-01T00:00:00.000Z" };
    try testing.expectError(error.Conflict, edit.updateBody(a, testing.allocator, &c.key, c.cipher, &d, 0, uid));
    d.expected_revision = "2026-11-01T00:00:00.000Z";
    _ = try edit.updateBody(a, testing.allocator, &c.key, c.cipher, &d, 0, uid);
}

// ---- M4: two writers on one store ----

const Writer = struct {
    fn run(s: *store.Store, n: u8, failures: *std.atomic.Value(u32)) void {
        var buf: [4096]u8 = undefined;
        for (0..60) |i| {
            const len = 100 + (@as(usize, n) * 397 + i * 53) % 3900;
            @memset(buf[0..len], 'a' + n);
            s.write("vault.json", buf[0..len]) catch {
                _ = failures.fetchAdd(1, .monotonic);
            };
        }
    }
};

test "M4: concurrent writes of one store file neither fail nor mix" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/home", .{tmp.sub_path});
    defer testing.allocator.free(path);
    var s = try store.Store.open(testing.allocator, testing.io, path, "/nonexistent");
    defer s.close();
    var failures: std.atomic.Value(u32) = .init(0);
    var threads: [6]std.Thread = undefined;
    for (&threads, 0..) |*t, i| t.* = try std.Thread.spawn(.{}, Writer.run, .{ &s, @as(u8, @intCast(i)), &failures });
    for (threads) |t| t.join();
    try testing.expectEqual(@as(u32, 0), failures.load(.monotonic));
    const data = (try s.read(testing.allocator, "vault.json")).?;
    defer testing.allocator.free(data);
    for (data) |ch| try testing.expectEqual(data[0], ch); // one writer's bytes only
    // no temp file left behind
    var it = s.dir.iterate();
    while (try it.next(testing.io)) |e| try testing.expect(!std.mem.endsWith(u8, e.name, ".tmp"));
}

// ---- M5, M9, m2: transport ----

/// A local TCP listener that accepts connections and never answers.
const Silent = struct {
    server: std.Io.net.Server,
    accepted: std.atomic.Value(u32) = .init(0),
    thread: ?std.Thread = null,

    fn start(self: *Silent) !u16 {
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
        self.server = try addr.listen(testing.io, .{ .reuse_address = true });
        self.thread = try std.Thread.spawn(.{}, loop, .{self});
        return self.server.socket.address.getPort();
    }

    fn loop(self: *Silent) void {
        while (true) {
            const conn = self.server.accept(testing.io) catch return;
            _ = self.accepted.fetchAdd(1, .monotonic);
            _ = conn; // held open, never answered
        }
    }
};

test "M5: a server that accepts and never answers times out" {
    var srv: Silent = .{ .server = undefined };
    const port = try srv.start();
    var http = api.Http.init(testing.allocator, testing.io);
    defer http.deinit();
    http.timeout_ms = 1000;
    http.allow_plaintext = true;
    const url = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}/api/sync", .{port});
    defer testing.allocator.free(url);
    const t0 = std.Io.Clock.awake.now(testing.io).toMilliseconds();
    try testing.expectError(error.Timeout, http.send(.GET, url, null, null, null, &.{}));
    const took = std.Io.Clock.awake.now(testing.io).toMilliseconds() - t0;
    try testing.expect(took >= 900 and took < 5000);
}

test "M9: a plain-http server is refused before anything is sent" {
    var srv: Silent = .{ .server = undefined };
    const port = try srv.start();
    var http = api.Http.init(testing.allocator, testing.io);
    defer http.deinit();
    const url = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}/identity/connect/token", .{port});
    defer testing.allocator.free(url);
    try testing.expectError(error.InsecureServer, http.send(.POST, url, null, "application/x-www-form-urlencoded", "password=secret-hash", &.{}));
    std.Io.sleep(testing.io, .fromMilliseconds(200), .awake) catch {};
    try testing.expectEqual(@as(u32, 0), srv.accepted.load(.monotonic));
    try testing.expectError(error.InsecureServer, api.requireHttps("http://vault.example"));
    try testing.expectError(error.InsecureServer, api.requireHttps("vault.example"));
    try api.requireHttps(" https://vault.example/ ");
    try api.requireHttps(""); // the default: bitwarden.com
}

test "m2: a refused connection says so" {
    // a port nothing listens on: bind, note it, close
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var s = try addr.listen(testing.io, .{});
    const port = s.socket.address.getPort();
    s.deinit(testing.io);
    var http = api.Http.init(testing.allocator, testing.io);
    defer http.deinit();
    http.allow_plaintext = true;
    const url = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}/", .{port});
    defer testing.allocator.free(url);
    try testing.expectError(error.ConnectionRefused, http.send(.GET, url, null, null, null, &.{}));
}

// ---- m2, p1: error text ----

test "p1/m2: every failure has a sentence, never a bare error name" {
    var buf: [512]u8 = undefined;
    const cases = [_]struct { e: anyerror, has: []const u8 }{
        .{ .e = error.ConnectionRefused, .has = "refused" },
        .{ .e = error.UnknownHostName, .has = "not found" },
        .{ .e = error.Timeout, .has = "did not answer" },
        .{ .e = error.InsecureServer, .has = "https://" },
        .{ .e = error.TlsInitializationFailed, .has = "TLS" },
        .{ .e = error.Network, .has = "server" },
        .{ .e = error.WrongPassword, .has = "master password" },
        .{ .e = error.TypeChange, .has = "type" },
        .{ .e = error.Conflict, .has = "changed" },
        .{ .e = error.InvalidTotp, .has = "authenticator key" },
        .{ .e = error.BadAccountFile, .has = "account.json" },
    };
    for (cases) |cs| {
        const t = session.describeError(&buf, cs.e);
        if (std.mem.indexOf(u8, t, cs.has) == null) {
            std.debug.print("{t}: '{s}' lacks '{s}'\n", .{ cs.e, t, cs.has });
            return error.TestUnexpectedResult;
        }
        try testing.expect(t.len > 0 and t[t.len - 1] != ' ');
    }
}

// ---- m6: the TOTP ring assumes a 30 s period ----

test "m6: the countdown ring follows the code's period" {
    try testing.expectApproxEqAbs(@as(f32, 0.3), totp.ringFraction(18, 60), 1e-6);
    try testing.expectApproxEqAbs(@as(f32, 0.6), totp.ringFraction(18, 30), 1e-6);
    try testing.expectApproxEqAbs(@as(f32, 1.0), totp.ringFraction(90, 90), 1e-6);
    try testing.expectApproxEqAbs(@as(f32, 0.0), totp.ringFraction(0, 0), 1e-6);
}

// ---- m7: folder names ----

test "m7: folder names are trimmed and bounded" {
    try testing.expectError(error.EmptyName, session.folderName(""));
    try testing.expectError(error.EmptyName, session.folderName(" \t\n "));
    const long: [1001]u8 = @splat('a');
    try testing.expectError(error.NameTooLong, session.folderName(&long));
    try testing.expectEqualStrings("Work", try session.folderName("  Work \n"));
}

// ---- m9: an empty connector error ----

test "m9: an empty connector error still says what happened" {
    const r = try twofactor.parseCallback(testing.allocator, "bitwarden://webauthn-callback?error=");
    switch (r) {
        .failed => |m| {
            defer testing.allocator.free(m);
            try testing.expect(std.mem.trim(u8, m, " ").len > 0);
        },
        .token => |t| {
            testing.allocator.free(t);
            return error.TestUnexpectedResult;
        },
    }
}

// ---- p3: names the UI cannot show ----

test "p3: display names never render blank or multi-line" {
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("(no name)", vault.displayName(&buf, ""));
    try testing.expectEqualStrings("(no name)", vault.displayName(&buf, "   "));
    try testing.expectEqualStrings("(no name)", vault.displayName(&buf, "\x00\t"));
    try testing.expectEqualStrings("line1 line2 tab-end", vault.displayName(&buf, "line1\nline2\ttab-end"));
    try testing.expectEqualStrings("x", vault.displayName(&buf, "\x00x"));
    try testing.expectEqualStrings("Ünïcødé ✓", vault.displayName(&buf, "Ünïcødé ✓"));
}

// ---- i1: dump is not the bw get item shape ----

test "i1: item JSON carries the keys of bw get item" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var uk = try testKey(9);
    const e = struct {
        fn s(al: std.mem.Allocator, k: *const crypto.SymmetricKey, p: []const u8) ![]const u8 {
            return crypto.encrypt(al, k, p);
        }
    }.s;
    const sync = try std.json.Stringify.valueAlloc(a, .{
        .profile = .{ .email = "a@b.c", .id = uid, .organizations = [_]u8{} },
        .folders = [_]u8{},
        .collections = [_]u8{},
        .ciphers = .{.{
            .id = "c-1",
            .type = 1,
            .name = try e(a, &uk, "item"),
            .revisionDate = "2026-11-02T00:00:00.000Z",
            .creationDate = "2026-11-01T00:00:00.000Z",
            .deletedDate = "2026-11-03T00:00:00.000Z",
            .login = .{
                .username = try e(a, &uk, "u"),
                .passwordRevisionDate = "2026-11-01T12:00:00.000Z",
                .fido2Credentials = .{.{ .credentialId = try e(a, &uk, "cred-1"), .rpId = try e(a, &uk, "example.com"), .creationDate = "2026-11-01T00:00:00.000Z" }},
            },
            .attachments = .{.{ .id = "att-1", .fileName = try e(a, &uk, "f.txt"), .size = "12", .sizeName = "12 Bytes" }},
        }},
    }, .{});
    var v = try vault.Vault.load(testing.allocator, sync, &uk);
    defer v.deinit();
    const item = try v.itemJson(a, &v.ciphers[0]);
    for ([_][]const u8{ "object", "id", "organizationId", "folderId", "type", "reprompt", "name", "notes", "favorite", "login", "fields", "passwordHistory", "collectionIds", "revisionDate", "creationDate", "deletedDate", "attachments", "deleted" }) |k| {
        if (jsonx.get(item, k) == null) {
            std.debug.print("missing key {s}\n", .{k});
            return error.TestUnexpectedResult;
        }
    }
    try testing.expectEqualStrings("item", jsonx.str(item, "object").?);
    try testing.expectEqualStrings("2026-11-03T00:00:00.000Z", jsonx.str(item, "deletedDate").?);
    const l = jsonx.object(item, "login").?;
    try testing.expectEqualStrings("2026-11-01T12:00:00.000Z", jsonx.str(l, "passwordRevisionDate").?);
    const f2 = jsonx.array(l, "fido2Credentials");
    try testing.expectEqual(@as(usize, 1), f2.len);
    try testing.expectEqualStrings("cred-1", jsonx.str(f2[0], "credentialId").?);
    try testing.expectEqualStrings("2026-11-01T00:00:00.000Z", jsonx.str(f2[0], "creationDate").?);
    const att = jsonx.array(item, "attachments");
    try testing.expectEqualStrings("f.txt", jsonx.str(att[0], "fileName").?);
}

test "m5 (e2e): a revisionDate from bw (milliseconds) matches the server's (microseconds)" {
    try std.testing.expect(edit.sameRevision("2026-11-11T17:42:23.609Z", "2026-11-11T17:42:23.609123Z"));
    try std.testing.expect(edit.sameRevision("2026-11-11T17:42:23Z", "2026-11-11T17:42:23.000000Z"));
    try std.testing.expect(edit.sameRevision("2026-11-11T17:42:23.609123Z", "2026-11-11T17:42:23.609123Z"));
    try std.testing.expect(!edit.sameRevision("2026-11-11T17:42:23.610Z", "2026-11-11T17:42:23.609123Z"));
    try std.testing.expect(!edit.sameRevision("2026-11-11T17:42:24.609Z", "2026-11-11T17:42:23.609Z"));
    try std.testing.expect(!edit.sameRevision("", "2026-11-11T17:42:23.609Z"));
}

test "R2-09: search ignores case beyond ASCII" {
    var b: [64]u8 = undefined;
    try std.testing.expectEqualStrings("pässwörd ✓ 日本", vault.foldCase(&b, "PÄSSWÖRD ✓ 日本"));
    try std.testing.expectEqualStrings("пароль ёж", vault.foldCase(&b, "ПАРОЛЬ ЁЖ"));
    try std.testing.expectEqualStrings("κωδικόσ", vault.foldCase(&b, "ΚΩΔΙΚΌΣ"));
    try std.testing.expectEqualStrings("κωδικόσ", vault.foldCase(&b, "κωδικός"));
    try std.testing.expectEqualStrings("łódź żółw", vault.foldCase(&b, "ŁÓDŹ ŻÓŁW"));
    try std.testing.expectEqualStrings("i", vault.foldCase(&b, "İ"));
    try std.testing.expectEqualStrings("\xff\xfe a", vault.foldCase(&b, "\xff\xfe A"));
}

test "R3-04: search folds Latin Extended-B, Greek with dialytika, and NFD to NFC" {
    var b: [128]u8 = undefined;
    var q: [128]u8 = undefined;
    // the query side and the item side fold to the same text
    const Same = struct {
        fn check(bb: *[128]u8, qq: *[128]u8, item: []const u8, query: []const u8) !void {
            const i = vault.foldCase(bb, item);
            const k = vault.foldCase(qq, query);
            if (std.mem.indexOf(u8, i, k) == null) {
                std.debug.print("'{s}' -> '{s}' does not contain '{s}' -> '{s}'\n", .{ item, i, query, k });
                return error.NoMatch;
            }
        }
    };
    try Same.check(&b, &q, "Șoseaua Ținutului", "șosea");
    try Same.check(&b, &q, "Ơn Trời Việt", "ơn trời");
    try Same.check(&b, &q, "ΪΑΣΩΝ Ϋ", "ϊασων");
    try Same.check(&b, &q, "ΪΑΣΩΝ Ϋ", "ϋ");
    try Same.check(&b, &q, "Ǆungla ǅ", "ǆungla");
    try Same.check(&b, &q, "Ǆungla ǅ", "ǆ");
    try Same.check(&b, &q, "Ǎ Ǐ Ǒ Ǔ", "ǎ ǐ ǒ ǔ");
    // decomposed (as macOS file names are) and composed meet
    try Same.check(&b, &q, "Cafe\u{301} Re\u{301}sume\u{301}", "café");
    try Same.check(&b, &q, "Café Résumé", "re\u{301}sum");
    try Same.check(&b, &q, "Vie\u{323}\u{302}t", "việt");
    // never longer than what it folds (callers size their buffers so)
    const all = "ȺȾǄ İ K Å ẞ Ϊ";
    try std.testing.expect(vault.foldCase(&b, all).len <= all.len);
}

test "R2-14: revision dates compare as instants, whatever the offset notation" {
    try std.testing.expect(edit.sameRevision("2026-11-11T17:42:23.609+00:00", "2026-11-11T17:42:23.609123Z"));
    try std.testing.expect(edit.sameRevision("2026-11-11T19:42:23.609+02:00", "2026-11-11T17:42:23.609Z"));
    try std.testing.expect(edit.sameRevision("2026-11-11T17:42:23.609-00:00", "2026-11-11T17:42:23.609Z"));
    try std.testing.expect(!edit.sameRevision("2026-11-11T17:42:23.609+01:00", "2026-11-11T17:42:23.609Z"));
    try std.testing.expect(!edit.sameRevision("2026-11-11 17:42", "2026-11-11T17:42:00Z"));
    try std.testing.expectEqual(@as(?i64, 0), edit.parseIsoMs("1970-01-01T00:00:00Z"));
    try std.testing.expectEqual(@as(?i64, 1794304800123), edit.parseIsoMs("2026-11-10T10:00:00.123Z"));
    try std.testing.expectEqual(@as(?i64, null), edit.parseIsoMs("2026-13-10T10:00:00Z"));
    try std.testing.expectEqual(@as(?i64, null), edit.parseIsoMs("not a date"));
}

test "R2-14: a draft that gives nothing changes nothing" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const P = struct {
        fn draft(al: std.mem.Allocator, s: []const u8) !edit.Draft {
            return edit.draftFromJson(al, try std.json.parseFromSliceLeaky(std.json.Value, al, s, .{}));
        }
    };
    try std.testing.expect((try P.draft(a, "{}")).changesNothing());
    try std.testing.expect((try P.draft(a, "{\"type\":1,\"revisionDate\":\"2026-11-10T10:00:00Z\"}")).changesNothing());
    try std.testing.expect(!(try P.draft(a, "{\"name\":\"x\"}")).changesNothing());
    try std.testing.expect(!(try P.draft(a, "{\"login\":{\"username\":null}}")).changesNothing());
    try std.testing.expect(!(try P.draft(a, "{\"folderId\":null}")).changesNothing());
    try std.testing.expect(!(try P.draft(a, "{\"fields\":[]}")).changesNothing());
}

test "R2-10: keys of another item type, and a whole part set to null, are refused" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{
        "{\"type\":1,\"card\":{\"number\":\"4111\"}}",
        "{\"type\":3,\"login\":{\"username\":\"u\"}}",
        "{\"type\":1,\"sshKey\":{\"privateKey\":\"k\"}}",
        "{\"type\":1,\"secureNote\":{\"type\":0}}",
        "{\"type\":1,\"login\":null}",
        "{\"type\":3,\"card\":null}",
    }) |s| {
        const j = try std.json.parseFromSliceLeaky(std.json.Value, a, s, .{});
        if (edit.draftFromJson(a, j)) |_| {
            std.debug.print("accepted: {s}\n", .{s});
            return error.TestUnexpectedResult;
        } else |e| try std.testing.expectEqual(error.BadDraft, e);
    }
    // a part of another type that is null is how `bw` and `dump` say "none"
    for ([_][]const u8{ "{\"type\":1,\"card\":null,\"identity\":null,\"secureNote\":null,\"sshKey\":null}", "{\"type\":2,\"secureNote\":{\"type\":0}}" }) |s| {
        _ = try edit.draftFromJson(a, try std.json.parseFromSliceLeaky(std.json.Value, a, s, .{}));
    }
}

test "R2-15: password history dates are checked; a missing one is now" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const badj = try std.json.parseFromSliceLeaky(std.json.Value, a, "{\"type\":1,\"passwordHistory\":[{\"password\":\"p\",\"lastUsedDate\":\"not a date\"}]}", .{});
    try std.testing.expectError(error.BadDraft, edit.draftFromJson(a, badj));
    const j = try std.json.parseFromSliceLeaky(std.json.Value, a, "{\"type\":1,\"name\":\"n\",\"passwordHistory\":[{\"password\":\"p\"}]}", .{});
    const d = try edit.draftFromJson(a, j);
    var raw: [64]u8 = @splat(9);
    var key = try crypto.SymmetricKey.fromBytes(&raw);
    defer key.wipe();
    const body = try std.json.parseFromSliceLeaky(std.json.Value, a, try edit.createBody(a, &key, &d, null, &.{}, "u", 1794304800123), .{});
    const h = body.object.get("passwordHistory").?.array.items[0];
    try std.testing.expectEqualStrings("2026-11-10T10:00:00.123Z", h.object.get("lastUsedDate").?.string);
}

test "R2-12: a login names its server; an empty one is not bitwarden.com" {
    try testing.expectError(error.NoServer, api.requireServer(""));
    try testing.expectError(error.NoServer, api.requireServer("  "));
    try testing.expectError(error.InsecureServer, api.requireServer("http://vault.example"));
    try api.requireServer("https://vault.bitwarden.com");
    var buf: [600]u8 = undefined;
    try testing.expect(std.mem.indexOf(u8, session.describeError(&buf, error.NoServer), "https://vault.bitwarden.com") != null);
}

/// A local plain-http server that answers every request with headers and
/// then a body: one byte every 100 ms (`trickle`), or 2 MiB at once.
const Answering = struct {
    server: std.Io.net.Server,
    trickle: bool,

    fn start(self: *Answering) !u16 {
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
        self.server = try addr.listen(testing.io, .{ .reuse_address = true });
        _ = try std.Thread.spawn(.{}, loop, .{self});
        return self.server.socket.address.getPort();
    }

    fn loop(self: *Answering) void {
        while (true) {
            const conn = self.server.accept(testing.io) catch return;
            var rb: [4096]u8 = undefined;
            var r = conn.reader(testing.io, &rb);
            // the request head, up to its blank line
            while (true) {
                const line = r.interface.takeDelimiterInclusive('\n') catch break;
                if (line.len <= 2) break;
            }
            var wb: [4096]u8 = undefined;
            var w = conn.writer(testing.io, &wb);
            const big = 2 << 20;
            w.interface.print("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n", .{@as(usize, if (self.trickle) 100_000 else big)}) catch continue;
            w.interface.flush() catch continue;
            if (self.trickle) {
                for (0..100_000) |_| {
                    w.interface.writeByte(' ') catch break;
                    w.interface.flush() catch break;
                    std.Io.sleep(testing.io, .fromMilliseconds(100), .awake) catch {};
                }
            } else {
                var chunk: [4096]u8 = @splat(' ');
                for (0..big / chunk.len) |_| w.interface.writeAll(&chunk) catch break;
                w.interface.flush() catch {};
            }
        }
    }
};

test "R2-17: an answer that keeps trickling in still has a deadline" {
    // outlives the test: its thread keeps accepting until the run exits
    const srv = try std.heap.page_allocator.create(Answering);
    srv.* = .{ .server = undefined, .trickle = true };
    const port = try srv.start();
    var http = api.Http.init(testing.allocator, testing.io);
    defer http.deinit();
    http.timeout_ms = 1000; // never silent that long
    http.deadline_ms = 1500;
    http.allow_plaintext = true;
    const url = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}/api/sync", .{port});
    defer testing.allocator.free(url);
    const t0 = std.Io.Clock.awake.now(testing.io).toMilliseconds();
    try testing.expectError(error.Deadline, http.send(.GET, url, null, null, null, &.{}));
    const took = std.Io.Clock.awake.now(testing.io).toMilliseconds() - t0;
    try testing.expect(took >= 1400 and took < 5000);
    var buf: [600]u8 = undefined;
    try testing.expect(std.mem.indexOf(u8, session.describeError(&buf, error.Deadline), "1.5 seconds") != null);
}

test "R2-17: an answer larger than the limit is refused" {
    // outlives the test: its thread keeps accepting until the run exits
    const srv = try std.heap.page_allocator.create(Answering);
    srv.* = .{ .server = undefined, .trickle = false };
    const port = try srv.start();
    var http = api.Http.init(testing.allocator, testing.io);
    defer http.deinit();
    http.max_response = 1 << 20;
    http.allow_plaintext = true;
    const url = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}/api/sync", .{port});
    defer testing.allocator.free(url);
    try testing.expectError(error.ResponseTooLarge, http.send(.GET, url, null, null, null, &.{}));
}

/// Answers every request with one fixed status and body.
const Canned = struct {
    server: std.Io.net.Server,
    head: []const u8,
    body: []const u8,

    fn start(self: *Canned) !u16 {
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
        self.server = try addr.listen(testing.io, .{ .reuse_address = true });
        _ = try std.Thread.spawn(.{}, loop, .{self});
        return self.server.socket.address.getPort();
    }

    fn loop(self: *Canned) void {
        while (true) {
            const conn = self.server.accept(testing.io) catch return;
            var rb: [4096]u8 = undefined;
            var r = conn.reader(testing.io, &rb);
            while (true) {
                const line = r.interface.takeDelimiterInclusive('\n') catch break;
                if (line.len <= 2) break;
            }
            var wb: [4096]u8 = undefined;
            var w = conn.writer(testing.io, &wb);
            w.interface.print("HTTP/1.1 {s}\r\nConnection: close\r\nContent-Length: {d}\r\n\r\n{s}", .{ self.head, self.body.len, self.body }) catch continue;
            w.interface.flush() catch {};
        }
    }
};

fn refreshAgainst(head: []const u8, body: []const u8) anyerror!void {
    // outlives the call: its thread keeps accepting until the test exits
    const srv = try std.heap.page_allocator.create(Canned);
    srv.* = .{ .server = undefined, .head = head, .body = body };
    const port = try srv.start();
    var http = api.Http.init(testing.allocator, testing.io);
    defer http.deinit();
    http.allow_plaintext = true;
    const base = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}", .{port});
    defer testing.allocator.free(base);
    var env = try api.Env.fromBase(testing.allocator, base);
    defer env.deinit(testing.allocator);
    var t = try api.refresh(&http, &env, "refresh-token");
    t.deinit(testing.allocator);
}

test "R3-06: only a refused grant ends the session, not any 400" {
    try testing.expectError(error.Unauthorized, refreshAgainst("400 Bad Request", "{\"error\":\"invalid_grant\"}"));
    try testing.expectError(error.Unauthorized, refreshAgainst("401 Unauthorized", ""));
    // a proxy's or a server's other 400: an error, but the session stays
    const proxy = refreshAgainst("400 Bad Request", "<html>400 Bad Request</html>");
    try testing.expect(proxy != error.Unauthorized);
    try testing.expect(std.meta.isError(proxy));
    const other = refreshAgainst("400 Bad Request", "{\"error\":\"invalid_request\"}");
    try testing.expect(other != error.Unauthorized);
}

test "R3-08: linked fields of identities name their field" {
    try testing.expectEqualStrings("First name", vault.linkedLabel(416));
    try testing.expectEqualStrings("Email", vault.linkedLabel(410));
    try testing.expectEqualStrings("Full name", vault.linkedLabel(418));
    try testing.expectEqualStrings("Password", vault.linkedLabel(101));
    try testing.expectEqualStrings("Number", vault.linkedLabel(305));
    try testing.expectEqualStrings("a field", vault.linkedLabel(999));
}

test "R3-08: a deadline under a second reads in milliseconds" {
    var b: [32]u8 = undefined;
    try testing.expectEqualStrings("1 ms", session.durationText(&b, 1));
    try testing.expectEqualStrings("250 ms", session.durationText(&b, 250));
    try testing.expectEqualStrings("1.5 seconds", session.durationText(&b, 1500));
    try testing.expectEqualStrings("300 seconds", session.durationText(&b, 300000));
}
