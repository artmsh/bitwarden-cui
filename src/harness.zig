//! Headless driver for the real GUI code: a hidden CUI window on the
//! software renderer, input injected through CUI's own input API, frames
//! stepped by hand, screenshots written as PNG.
//!
//!   bwcui-harness shots   <out-dir>   < master-password     screenshots of every screen
//!   bwcui-harness memscan <out-dir>   < master-password     secrets left in memory after lock
//!   bwcui-harness rw      <out-dir>   < master-password     read and write items through the window
//!   bwcui-harness autolock <out-dir>  < master-password     the 1-minute vault timeout, in real time
//!
//! rw clicks and types through CUI's input API at the places the UI code
//! marked (cuix.mark), on a private pasteboard: copies the GitHub item's
//! values with its copy buttons, edits it in the item window, creates a
//! login, moves it to the trash, and writes what it read to <out-dir>/rw.json
//! for tests/gui-e2e.sh to check against the official CLI.
//!
//! BWCUI_HOME must point at a copy of an account's state (the harness
//! unlocks and syncs it). The master password comes on stdin, is kept
//! XOR-masked, and is typed one character at a time, so the only plaintext
//! copies are the ones the app makes.
const std = @import("std");
const core = @import("core");
const c = @import("c");
const App = @import("gui/app.zig").App;
const x = @import("gui/cuix.zig");
const vv = @import("gui/vault_view.zig");

const secure = core.secure;
const W = 1100;
var H: u32 = 720;
const S = 2;
var probe: x.Probe = .{};

var capp: *c.cui_app = undefined;
var ui: *c.cui_ctx = undefined;
var app: *App = undefined;
var out_dir: []const u8 = "";
var io: std.Io = undefined;

/// CUI's own present step (internal to its app loop): renders the frame into
/// the hidden window's surfaces as the real app does every frame.
extern fn cui__app_render(app: *c.cui_app) void;

fn step() void {
    c.harness_pump();
    probe.frame += 1;
    c.cui_set_viewport(ui, W, @floatFromInt(H), S);
    c.cui_begin_frame(ui, 1.0 / 60.0);
    app.frame(ui);
    c.cui_end_frame(ui);
    cui__app_render(capp);
}

fn frames(n: usize) void {
    for (0..n) |_| step();
}

fn sleepMs(ms: u64) void {
    io.sleep(.fromMilliseconds(@intCast(ms)), .awake) catch {};
}

fn waitIdle(seconds: u32) bool {
    var i: u32 = 0;
    while (i < seconds * 50) : (i += 1) {
        step();
        if (app.worker.idle()) {
            frames(3);
            return true;
        }
        sleepMs(20);
    }
    return false;
}

var shot_buf: ?[]u8 = null;

fn shot(name: []const u8) void {
    const w = W * S;
    const h = H * S;
    // one buffer for all shots: the software renderer is incremental and
    // repaints only what changed since it last drew into this buffer
    const px = shot_buf orelse (std.heap.c_allocator.alloc(u8, w * h * 4) catch return);
    shot_buf = px;
    if (!c.cui_app_screenshot(capp, px.ptr, w, @intCast(h))) return std.debug.print("screenshot failed\n", .{});
    var pbuf: [512]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&pbuf, "{s}/{s}", .{ out_dir, name }, 0) catch return;
    _ = c.cui_write_png(path.ptr, px.ptr, w, @intCast(h), w * 4);
    std.debug.print("shot {s}\n", .{path});
}

/// A secret kept masked: plain = masked ^ mask, never stored whole.
const Masked = struct {
    masked: [256]u8 = @splat(0),
    mask: [256]u8 = @splat(0),
    len: usize = 0,

    fn fromPlain(p: []u8) Masked {
        var m: Masked = .{};
        m.len = @min(p.len, 256);
        core.crypto.randomBytes(m.mask[0..m.len]);
        for (0..m.len) |i| m.masked[i] = p[i] ^ m.mask[i];
        secure.zero(p);
        return m;
    }

    /// Type it into the focused field, one character per frame.
    fn typeIn(self: *const Masked) void {
        var i: usize = 0;
        while (i < self.len) {
            const lead = self.masked[i] ^ self.mask[i];
            const n: usize = std.unicode.utf8ByteSequenceLength(lead) catch 1;
            var ch: [8]u8 = @splat(0);
            for (0..n) |k| ch[k] = self.masked[i + k] ^ self.mask[i + k];
            c.cui_input_text(ui, &ch);
            secure.zero(&ch);
            step();
            i += n;
        }
    }

    /// Masked copy of bytes that stay where they are (keys, tokens).
    fn fromCopy(src: []const u8) Masked {
        var tmp: [256]u8 = undefined;
        const n = @min(src.len, tmp.len);
        @memcpy(tmp[0..n], src[0..n]);
        return fromPlain(tmp[0..n]);
    }

    fn scan(self: *const Masked, what: []const u8) c_int {
        var hits: [16]c.memscan_hit = undefined;
        const n = c.memscan(&self.masked, &self.mask, self.len, &hits, hits.len);
        std.debug.print("memscan {s}: {d} hit(s)\n", .{ what, n });
        for (hits[0..@intCast(@min(n, 16))]) |h| std.debug.print("  0x{x} tag={d} prot={d}\n", .{ h.addr, h.tag, h.prot });
        return n;
    }
};

fn key(k: c_uint, mods: c_int) void {
    c.cui_input_key(ui, k, true, mods);
    step();
    c.cui_input_key(ui, k, false, mods);
    step();
    if (mods != 0) {
        // releasing the modifiers: a modifier-only event, as Cocoa's flagsChanged sends
        c.cui_input_key(ui, c.CUI_KEY_NONE, false, 0);
        step();
    }
}

fn readPassword() Masked {
    var buf: [512]u8 = undefined;
    defer secure.zero(&buf);
    var rbuf: [512]u8 = undefined;
    defer secure.zero(&rbuf);
    var r = std.Io.File.stdin().reader(io, &rbuf);
    const n = r.interface.readSliceShort(&buf) catch 0;
    var s = buf[0..n];
    while (s.len > 0 and (s[s.len - 1] == '\n' or s[s.len - 1] == '\r')) s = s[0 .. s.len - 1];
    return Masked.fromPlain(s);
}

fn unlock(pw: *const Masked) bool {
    pw.typeIn();
    const typed = std.mem.sliceTo(&app.lock.password, 0).len;
    key(c.CUI_KEY_ENTER, 0);
    if (!waitIdle(60)) return false;
    if (app.screen == .vault) return true;
    // what the window had: the field's length (not its contents) and its message
    std.debug.print("harness: unlock: typed {d} of {d} bytes, error: {s}\n", .{ typed, pw.len, if (app.lock.err.buf[0] != 0) std.mem.sliceTo(&app.lock.err.buf, 0) else "-" });
    return false;
}

pub fn main(init: std.process.Init) !void {
    io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len < 3) {
        std.debug.print("usage: bwcui-harness shots|rw|memscan|autolock|login-error <out-dir> < password\n", .{});
        std.process.exit(2);
    }
    out_dir = args[2];
    const mode = args[1];
    const env = init.environ_map;

    // rw: tall enough that the whole item window is on screen
    if (std.mem.eql(u8, mode, "rw")) H = 1500;
    x.probe = &probe;
    app = try App.create(secure.allocator, io, env.get("BWCUI_HOME"), env.get("HOME") orelse "/tmp");
    defer app.destroy();
    var pw = readPassword();

    capp = c.cui_app_create(&x.o(c.cui_app_desc, .{
        .title = "harness",
        .width = W,
        .height = @as(c_int, @intCast(H)),
        .hidden = true,
        .renderer = c.CUI_RENDERER_SOFTWARE,
        .accent = c.CUI_ACCENT_BLUE,
        .theme = @as(c_uint, if (std.mem.eql(u8, env.get("HARNESS_THEME") orelse "", "dark")) c.CUI_THEME_DARK else c.CUI_THEME_LIGHT),
        .allocator = .{ .alloc = secure.cAllocWipe, .realloc = secure.cReallocWipe, .free = secure.cFreeWipe, .user = null },
    })) orelse return error.NoApp;
    defer c.cui_app_destroy(capp);
    c.harness_quiet();
    ui = c.cui_app_ui(capp).?;
    frames(4);

    if (std.mem.eql(u8, mode, "shots")) {
        if (app.screen == .login) {
            shot("00-login.png");
            return;
        }
        shot("01-lock.png");
        if (!unlock(&pw)) return fail("unlock");
        if (!waitIdle(60)) return fail("sync");
        shot("02-vault.png");
        key(c.CUI_KEY_DOWN, 0);
        frames(30);
        shot("03-item.png");
        if (app.session.vault) |*v| {
            // a login with a TOTP seed, if there is one
            for (v.ciphers) |*cph| if (cph.kind == .login and cph.field(.totp) != null and !cph.deleted) {
                app.vault.select(cph.id);
                break;
            };
            // a code mid-period, so every capture shows the countdown alike
            while (true) {
                const left = 30 - @mod(std.Io.Clock.real.now(io).toSeconds(), 30);
                if (left >= 18 and left <= 24) break;
                step();
                sleepMs(200);
            }
            frames(30);
            shot("04-login-item.png");
            app.vault.filter = .trash;
            frames(20);
            shot("05-trash.png");
            app.vault.filter = .all;
            frames(5);
        }
        key(c.CUI_KEY_N, c.CUI_MOD_SUPER);
        frames(30);
        shot("06-editor-new.png");
        app.closeEditor();
        frames(5);
        key(c.CUI_KEY_G, c.CUI_MOD_SUPER);
        frames(30);
        shot("07-generator.png");
        app.gen.wipe();
        app.settings_ui.open = true;
        frames(30);
        shot("08-settings.png");
        app.settings_ui.open = false;
        frames(5);
        key(c.CUI_KEY_L, c.CUI_MOD_SUPER);
        _ = waitIdle(10);
        shot("09-locked.png");
        // window resized and back: new surfaces, possibly at a freed one's address
        const h0 = H;
        for ([_]u32{ 600, h0, 640, h0 }) |h| {
            H = h;
            frames(5);
        }
        shot("10-resized.png");
        // idle: the window releases its off-screen surfaces after 2 s; the
        // next frames draw into new ones (possibly at a released address)
        for (0..2) |_| {
            const end = bootMs() + 2600;
            while (bootMs() < end) {
                c.harness_pump();
                sleepMs(50);
            }
            key(c.CUI_KEY_TAB, 0);
            frames(5);
        }
        return;
    }

    if (std.mem.eql(u8, mode, "rw")) return readWrite(&pw);
    if (std.mem.eql(u8, mode, "autolock")) return autoLock(&pw);
    if (std.mem.eql(u8, mode, "login-error")) return loginError(&pw, env.get("HARNESS_SERVER") orelse fail("HARNESS_SERVER"));

    if (std.mem.eql(u8, mode, "memscan")) {
        var failures: u32 = 0;
        // 1. a wrong password typed and submitted on the lock screen
        var sbuf: [24]u8 = undefined;
        var rnd: [8]u8 = undefined;
        core.crypto.randomBytes(&rnd);
        _ = std.fmt.bufPrint(&sbuf, "Zq{x}!#", .{rnd}) catch unreachable;
        secure.zero(&rnd);
        const sentinel = Masked.fromPlain(sbuf[0..20]);
        sentinel.typeIn();
        if (sentinel.scan("sentinel while typed (expect >= 1)") < 1) failures += 1;
        key(c.CUI_KEY_ENTER, 0);
        if (!waitIdle(60)) return fail("wrong-password attempt");
        frames(10);
        if (sentinel.scan("sentinel after the failed unlock (expect 0)") != 0) failures += 1;

        // 2. unlock, reveal a password, then lock
        if (!unlock(&pw)) return fail("unlock");
        _ = waitIdle(60);
        var item_pw: ?Masked = null;
        if (app.session.vault) |*v| {
            for (v.ciphers) |*cph| if (cph.kind == .login and cph.field(.password) != null and !cph.deleted and !cph.reprompt) {
                const p = (v.decryptField(secure.allocator, cph, .password) catch null) orelse continue;
                defer secure.allocator.free(p);
                if (p.len < 6) continue;
                item_pw = Masked.fromPlain(p);
                app.vault.select(cph.id);
                frames(3);
                vv.requestSecret(app, cph, .{ .reveal = .password });
                break;
            };
        }
        frames(10);
        if (item_pw) |*ip| {
            if (ip.scan("item password while shown (expect >= 1)") < 1) failures += 1;
        } else std.debug.print("no login with a password to reveal\n", .{});

        // master password: wiped as soon as unlock is done
        if (pw.scan("master password while unlocked (expect 0)") != 0) failures += 1;

        // key material and tokens. live: the unlocked session holds it (a
        // positive control for the scan); not live: only ever transient
        var held: Held = .{};
        const ses = &app.session;
        if (ses.user_key) |*k| {
            held.add(&k.enc, "user key, enc half", true);
            held.add(&k.mac, "user key, mac half", true);
        }
        if (ses.refresh_token) |t| held.add(t, "refresh token", true);
        if (ses.access_token) |t| held.add(t[t.len -| 43..], "access token signature", true);
        var orgs: usize = 0;
        if (ses.vault) |*v| for (v.orgs) |*org| if (org.key) |*k| {
            held.add(&k.enc, "organization key, enc half", true);
            held.add(&k.mac, "organization key, mac half", true);
            orgs += 1;
        };
        if (std.mem.eql(u8, env.get("HARNESS_EXPECT_ORG") orelse "", "1") and orgs == 0) {
            std.debug.print("no organization key to check (HARNESS_EXPECT_ORG=1)\n", .{});
            failures += 1;
        }
        deriveTransient(&held, &pw, ses);
        for (held.items[0..held.n]) |*h| {
            var lbuf: [96]u8 = undefined;
            const n = h.m.scan(std.fmt.bufPrint(&lbuf, "{s} while unlocked (expect {s})", .{ h.what, if (h.live) ">= 1" else "0" }) catch h.what);
            if (if (h.live) n < 1 else n != 0) failures += 1;
        }
        key(c.CUI_KEY_L, c.CUI_MOD_SUPER);
        _ = waitIdle(10);
        frames(10);
        if (item_pw) |*ip| if (ip.scan("item password after lock (expect 0)") != 0) {
            failures += 1;
        };
        if (pw.scan("master password after lock (expect 0)") != 0) failures += 1;
        for (held.items[0..held.n]) |*h| {
            var lbuf: [96]u8 = undefined;
            if (h.m.scan(std.fmt.bufPrint(&lbuf, "{s} after lock (expect 0)", .{h.what}) catch h.what) != 0) failures += 1;
        }
        std.debug.print("{s}\n", .{if (failures == 0) "memscan: PASS" else "memscan: FAIL"});
        if (failures != 0) std.process.exit(1);
        return;
    }
    return fail("unknown mode");
}

fn fail(what: []const u8) noreturn {
    std.debug.print("harness: {s} failed (screen {t})\n", .{ what, app.screen });
    shot("fail.png");
    std.process.exit(1);
}

// ===================================================================== rw

fn click(name: []const u8) void {
    frames(2);
    const r = probe.find(name) orelse return failf("no widget '{s}' on screen", .{name});
    const cx = r.x + r.w / 2;
    const cy = r.y + r.h / 2;
    if (r.w <= 0 or r.h <= 0 or cx < 0 or cy < 0 or cx > W or cy > @as(f32, @floatFromInt(H)))
        return failf("widget '{s}' is off screen ({d:.0},{d:.0} {d:.0}x{d:.0})", .{ name, r.x, r.y, r.w, r.h });
    c.cui_input_mouse_move(ui, cx, cy);
    step();
    c.cui_input_mouse_button(ui, c.CUI_MOUSE_LEFT, true);
    step();
    c.cui_input_mouse_button(ui, c.CUI_MOUSE_LEFT, false);
    frames(3);
}

fn typeText(s: []const u8) void {
    var i: usize = 0;
    while (i < s.len) {
        const n: usize = std.unicode.utf8ByteSequenceLength(s[i]) catch 1;
        var ch: [8]u8 = @splat(0);
        @memcpy(ch[0..n], s[i .. i + n]);
        c.cui_input_text(ui, &ch);
        step();
        i += n;
    }
}

/// Click a text field, select all, type over it.
fn replace(name: []const u8, s: []const u8) void {
    click(name);
    key(c.CUI_KEY_A, c.CUI_MOD_SUPER);
    typeText(s);
    frames(2);
}

/// Click a copy button and return what landed on the pasteboard.
fn copied(gpa: std.mem.Allocator, name: []const u8, concealed: ?*bool) []const u8 {
    c.bwp_clipboard_use("local.bwcui.harness");
    c.bwp_clipboard_set("", 0, false, 0);
    click(name);
    frames(5);
    const p = c.bwp_clipboard_get() orelse return failf("'{s}' copied nothing", .{name});
    if (concealed) |k| k.* = c.bwp_clipboard_concealed();
    return gpa.dupe(u8, std.mem.span(p)) catch "";
}

fn selectedName() []const u8 {
    const v = &(app.session.vault orelse return "");
    for (v.ciphers) |*cph| if (app.vault.selected.eql(cph.id)) return cph.plain_name;
    return "";
}

fn search(q: []const u8) void {
    replace("list.search", q);
    frames(5);
}

fn readWrite(pw: *const Masked) void {
    var arena: std.heap.ArenaAllocator = .init(std.heap.c_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    c.bwp_clipboard_use("local.bwcui.harness");
    if (app.screen != .locked) return fail("expected the lock screen (log in with the CLI first)");
    if (!unlock(pw)) return fail("unlock");
    if (!waitIdle(60)) return fail("sync");

    // ---- read: the GitHub item through its copy buttons ----
    search("GitHub");
    if (!std.mem.eql(u8, selectedName(), "GitHub")) return failf("search selected '{s}'", .{selectedName()});
    shot("rw-01-read.png");
    var concealed = false;
    const username = copied(a, "detail.copy.username", null);
    const password = copied(a, "detail.copy.password", &concealed);
    const totp_at = std.Io.Clock.real.now(io).toSeconds();
    const totp = copied(a, "detail.copy.totp", null);
    const uri0 = copied(a, "detail.copy.uri0", null);
    const uri1 = copied(a, "detail.copy.uri1", null);
    const notes = copied(a, "detail.copy.notes", null);
    const api_token = copied(a, "detail.copy.custom:api token", null);

    // ---- write: edit it in the item window ----
    click("detail.edit");
    if (app.editor == null) return fail("the item window did not open");
    replace("editor.username", "gui-user@example.com");
    replace("editor.password", "GUI-Pa55-new!");
    replace("editor.notes", "notes from the window ✓");
    const tok_i = blk: {
        const e = app.editor.?;
        for (e.custom[0..e.custom_count], 0..) |*f, i| if (std.mem.eql(u8, std.mem.sliceTo(&f.name, 0), "api token")) break :blk i;
        return fail("no 'api token' field in the item window");
    };
    replace(std.fmt.allocPrint(a, "editor.custom{d}.value", .{tok_i}) catch unreachable, "ghp_from_window");
    click("editor.add_uri");
    replace("editor.uri2", "https://gui.example/x");
    shot("rw-02-edit.png");
    click("editor.save");
    if (!waitIdle(60)) return fail("save");
    frames(5);
    if (app.editor != null) return fail("the item window stayed open after Save");

    // ---- create a login in the window ----
    key(c.CUI_KEY_N, c.CUI_MOD_SUPER);
    frames(5);
    if (app.editor == null) return fail("⌘N did not open the item window");
    replace("editor.name", "GUI created ✓");
    replace("editor.username", "gui-new-user");
    replace("editor.password", "gui-new-Pa55");
    replace("editor.totp", "JBSWY3DPEHPK3PXP");
    replace("editor.uri0", "https://created.example/login");
    click("editor.add_field");
    frames(30); // let the menu finish opening, as a person would
    click("editor.add_field.Hidden");
    frames(10);
    replace("editor.custom0.name", "pin");
    replace("editor.custom0.value", "2468");
    shot("rw-03-create.png");
    click("editor.save");
    if (!waitIdle(60)) return fail("create");
    frames(5);
    if (app.editor != null) return fail("the item window stayed open after creating");
    if (!std.mem.eql(u8, selectedName(), "GUI created ✓")) return failf("after create, selected '{s}'", .{selectedName()});
    const created_id = a.dupe(u8, app.vault.selected.get()) catch "";

    // ---- move it to the trash through the confirm dialog ----
    click("detail.delete");
    click("confirm.ok");
    if (!waitIdle(60)) return fail("delete");
    frames(5);
    shot("rw-04-deleted.png");

    var out: std.Io.Writer.Allocating = .init(a);
    std.json.Stringify.value(.{
        .username = username,
        .password = password,
        .password_concealed = concealed,
        .totp = totp,
        .totp_at = totp_at,
        .uri0 = uri0,
        .uri1 = uri1,
        .notes = notes,
        .api_token = api_token,
        .created_id = created_id,
    }, .{}, &out.writer) catch return fail("json");
    const path = std.fmt.allocPrint(a, "{s}/rw.json", .{out_dir}) catch return;
    std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = out.written() }) catch return fail("write rw.json");
    c.bwp_clipboard_set("", 0, false, 0);
    c.bwp_clipboard_use(null);
    std.debug.print("rw: done\n", .{});
}

fn failf(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("harness: " ++ fmt ++ "\n", args);
    fail("rw");
}

// ===================================================================== memscan

const Held = struct {
    const Item = struct { m: Masked, what: []const u8, live: bool };
    items: [16]Item = undefined,
    n: usize = 0,

    fn add(self: *Held, bytes: []const u8, what: []const u8, live: bool) void {
        if (self.n == self.items.len or bytes.len < 16) return;
        self.items[self.n] = .{ .m = Masked.fromCopy(bytes), .what = what, .live = live };
        self.n += 1;
    }
};

/// Keys that exist only during unlock and sync: the master key and the
/// stretched master key (derived again here from the typed password) and
/// the RSA private exponent (decrypted with the user key). The harness
/// keeps only masked copies and scrubs its own stack afterwards, so a hit
/// is the app's.
noinline fn deriveTransient(held: *Held, pw: *const Masked, ses: *core.session.Session) void {
    const gpa = secure.allocator;
    const acct = ses.account orelse return;
    {
        var plain: [256]u8 = undefined;
        defer secure.zero(&plain);
        for (0..pw.len) |i| plain[i] = pw.masked[i] ^ pw.mask[i];
        var mk = core.crypto.deriveMasterKey(io, plain[0..pw.len], acct.email, acct.kdf) catch return;
        defer secure.zero(&mk);
        var st = core.crypto.stretchMasterKey(&mk);
        defer st.wipe();
        held.add(&mk, "master key", false);
        held.add(&st.enc, "stretched master key, enc half", false);
        held.add(&st.mac, "stretched master key, mac half", false);
    }
    if (acct.protected_private_key) |ppk| if (ses.user_key) |*uk| {
        const der = core.crypto.decryptStr(gpa, uk, ppk) catch return;
        defer secure.free(gpa, der);
        var pk = core.rsa.parsePrivateKey(gpa, der) catch return;
        defer pk.deinit();
        const d = std.mem.trimStart(u8, pk.d, &.{0});
        held.add(d[0..@min(d.len, 64)], "RSA private exponent (head)", false);
        held.add(d[d.len -| 64..], "RSA private exponent (tail)", false);
    };
    secure.scrubStack(1024 * 1024);
}

/// The login screen, typed into as a person would, against `server`; prints
/// the message the window shows (tests/tls-trust.sh: an untrusted server
/// certificate must surface macOS's reason).
fn loginError(pw: *const Masked, server: []const u8) void {
    if (app.screen != .login) return fail("login screen (BWCUI_HOME must hold no account)");
    app.login.choice = 2; // "Self-hosted": the server address field
    frames(3);
    click("login.url");
    typeText(server);
    click("login.email");
    typeText("nobody@example.invalid");
    click("login.password");
    pw.typeIn();
    click("login.submit");
    if (!waitIdle(30)) return fail("login");
    const msg = std.mem.sliceTo(&app.login.err.buf, 0);
    std.debug.print("harness: login screen says: {s}\n", .{msg});
    shot("login-error.png");
}

fn bootMs() i64 {
    return std.Io.Clock.boot.now(io).toMilliseconds();
}

/// Frames at ~10/s for `ms`; the time the vault locked, if it did.
fn runFor(ms: i64) ?i64 {
    const end = bootMs() + ms;
    while (bootMs() < end) {
        step();
        if (app.screen == .locked) return bootMs();
        sleepMs(100);
    }
    return null;
}

/// Bitwarden's vault timeout counts time since the last key press, click or
/// scroll in the app, not system-wide idleness: activity in the window
/// postpones the lock, and the lock comes a timeout after that activity
/// (synthetic input here leaves the Mac's own idle counter alone).
fn autoLock(pw: *const Masked) void {
    app.settings.lock_minutes = 1; // in memory only
    if (!unlock(pw)) return fail("unlock");
    if (!waitIdle(60)) return fail("sync");
    const opened = bootMs();
    if (runFor(40_000)) |_| return fail("locked within 40 s of unlocking");
    // activity in the window: a scroll over the item list
    c.cui_input_mouse_move(ui, 300, 300);
    c.cui_input_scroll(ui, 0, -1);
    const active = bootMs();
    if (runFor(40_000)) |_| return fail("locked 40 s after activity (80 s after unlocking)");
    const locked = runFor(30_000) orelse return fail("still unlocked 70 s after the last activity");
    const after = locked - active;
    std.debug.print("autolock: unlocked at 0 s, activity at {d} ms, locked at {d} ms ({d} ms after the activity)\n", .{ active - opened, locked - opened, after });
    if (after < 60_000 or after > 62_000) return failf("locked {d} ms after the activity, not 60-62 s", .{after});
    std.debug.print("autolock: ok\n", .{});
}
