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
const edit_ui = @import("gui/editor.zig");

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

/// A screenshot of `screen`, or a failed run: a vault that locked itself
/// mid-run (sleep, the timeout) must not pass as the screens after it.
fn shotOn(screen: @TypeOf(app.screen), name: []const u8) void {
    if (app.screen != screen) failf("{s}: the window shows {t}, not {t}", .{ name, app.screen, screen });
    shot(name);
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
    // the password goes into the lock screen's field and nowhere else
    if (app.screen != .locked) return false;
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
    if (std.mem.eql(u8, mode, "regress") or std.mem.eql(u8, mode, "r3") or std.mem.eql(u8, mode, "r4") or std.mem.eql(u8, mode, "r5") or std.mem.eql(u8, mode, "r5m")) H = 900;
    x.probe = &probe;
    // the Secure Enclave key answers without a finger here (no one is at
    // the sensor); everything else is the real path
    @import("gui/app.zig").touchid_biometry = false;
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
        shotOn(.locked, "01-lock.png");
        if (!unlock(&pw)) return fail("unlock");
        if (!waitIdle(60)) return fail("sync");
        shotOn(.vault, "02-vault.png");
        key(c.CUI_KEY_DOWN, 0);
        frames(30);
        shotOn(.vault, "03-item.png");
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
            shotOn(.vault, "04-login-item.png");
            app.vault.filter = .trash;
            frames(20);
            shotOn(.vault, "05-trash.png");
            app.vault.filter = .all;
            frames(5);
        }
        key(c.CUI_KEY_N, c.CUI_MOD_SUPER);
        frames(30);
        shotOn(.vault, "06-editor-new.png");
        app.closeEditor();
        frames(5);
        key(c.CUI_KEY_G, c.CUI_MOD_SUPER);
        frames(30);
        shotOn(.vault, "07-generator.png");
        app.gen.wipe();
        app.settings_ui.open = true;
        frames(30);
        shotOn(.vault, "08-settings.png");
        app.settings_ui.open = false;
        frames(5);
        key(c.CUI_KEY_L, c.CUI_MOD_SUPER);
        _ = waitIdle(10);
        shotOn(.locked, "09-locked.png");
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
    if (std.mem.eql(u8, mode, "regress")) return regress(&pw);
    if (std.mem.eql(u8, mode, "r3")) return round3(&pw);
    if (std.mem.eql(u8, mode, "r4")) return round4(&pw);
    if (std.mem.eql(u8, mode, "sidebar")) return sidebarChecks(&pw);
    if (std.mem.eql(u8, mode, "touchid")) return touchIdChecks(&pw);
    if (std.mem.eql(u8, mode, "r5")) return round5(&pw);
    if (std.mem.eql(u8, mode, "r5m")) return round5Member(&pw);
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

        // a right-to-left password: drawn through the shaper, whose cache
        // keeps copies of the text it shaped
        var rtl_pw: ?Masked = null;
        if (app.session.vault) |*v| {
            for (v.ciphers) |*cph| if (!cph.deleted and std.mem.eql(u8, cph.plain_name, "memscan:rtl")) {
                const p = (v.decryptField(secure.allocator, cph, .password) catch null) orelse continue;
                defer secure.allocator.free(p);
                rtl_pw = Masked.fromPlain(p);
                app.vault.select(cph.id);
                frames(3);
                vv.requestSecret(app, cph, .{ .reveal = .password });
                frames(10);
                break;
            };
        }
        if (rtl_pw) |*rp| {
            if (rp.scan("right-to-left password while shown (expect >= 1)") < 1) failures += 1;
        } else {
            std.debug.print("no item memscan:rtl\n", .{});
            failures += 1;
        }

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
        if (rtl_pw) |*rp| if (rp.scan("right-to-left password after lock (expect 0)") != 0) {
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
        for (e.custom.items, 0..) |*f, i| if (std.mem.eql(u8, f.name.get(), "api token")) break :blk i;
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

// ===================================================================== regress

/// The item named `name`, selected and shown.
fn selectNamed(name: []const u8) ?[]const u8 {
    const v = &(app.session.vault orelse return null);
    for (v.ciphers) |*cph| if (!cph.deleted and std.mem.eql(u8, cph.plain_name, name)) {
        app.vault.select(cph.id);
        frames(10);
        return cph.id;
    };
    return null;
}

fn onScreen(name: []const u8) bool {
    frames(2);
    const r = probe.find(name) orelse return false;
    return r.w > 0 and r.h > 0 and r.x >= 0 and r.y >= 0 and r.x + r.w <= W and r.y + r.h <= @as(f32, @floatFromInt(H));
}

/// Click if the widget is on screen; false (and nothing clicked) if not.
fn tryClick(name: []const u8) bool {
    if (!onScreen(name)) return false;
    click(name);
    return true;
}

fn editorOpen() bool {
    frames(3);
    return app.editor != null;
}

fn editorError() []const u8 {
    const e = app.editor orelse return "";
    return std.mem.sliceTo(&e.err, 0);
}

fn unsavedFlag() ?bool {
    if (!@hasDecl(c, "bwp_unsaved")) return null;
    return c.bwp_unsaved();
}

/// Scroll the pane under the widget until it is in the middle band of the
/// window (a scroll area shorter than the window clips what is at its
/// edges: a click there would land outside it).
fn scrollTo(name: []const u8) bool {
    var i: usize = 0;
    while (i < 80) : (i += 1) {
        const r = probe.find(name) orelse {
            std.debug.print("harness: scrollTo {s}: no such widget\n", .{name});
            return false;
        };
        const hh: f32 = @floatFromInt(H);
        if (onScreen(name) and r.y >= hh * 0.15 and r.y + r.h <= hh * 0.65) return true;
        c.cui_input_mouse_move(ui, @max(1, @min(W - 1, r.x + r.w / 2)), hh / 2);
        step();
        c.cui_input_scroll(ui, 0, if (r.y > hh / 2) -3 else 3);
        frames(4);
    }
    const ok = onScreen(name);
    if (!ok) {
        if (probe.find(name)) |r| std.debug.print("harness: scrollTo {s}: still at {d:.0},{d:.0} {d:.0}x{d:.0}\n", .{ name, r.x, r.y, r.w, r.h }) else std.debug.print("harness: scrollTo {s}: no such widget\n", .{name});
    }
    return ok;
}

/// After a check closed the editor it should have kept: open it again.
fn reopenOvercap() void {
    app.gen.open = false;
    if (app.editor != null) app.closeEditor();
    frames(5);
    _ = selectNamed("regress:overcap");
    key(c.CUI_KEY_E, c.CUI_MOD_SUPER);
    frames(10);
    if (app.editor == null) std.debug.print("harness: could not reopen regress:overcap\n", .{});
}

fn editorText(k: core.vault.FieldKind) []const u8 {
    const e = app.editor orelse return "";
    return e.value(k).get();
}

fn editorName() []const u8 {
    const e = app.editor orelse return "";
    return e.name.get();
}

fn discardArmed() bool {
    const e = app.editor orelse return false;
    return e.discard_armed;
}

fn listed(name: []const u8) bool {
    const v = &(app.session.vault orelse return false);
    for (app.vault.items.items) |ix| if (std.mem.eql(u8, v.ciphers[ix].plain_name, name)) return true;
    return false;
}

fn waitFile(path: []const u8, seconds: u32) bool {
    var i: u32 = 0;
    while (i < seconds * 10) : (i += 1) {
        if (std.Io.Dir.cwd().access(io, path, .{})) |_| return true else |_| {}
        step();
        sleepMs(100);
    }
    return false;
}

/// Checks for the window findings of the QA report, on items
/// tests/gui-regress.sh prepared. Writes <out-dir>/regress.json; the script
/// compares it, and the server afterwards, with what is expected.
fn regress(pw: *const Masked) void {
    var arena: std.heap.ArenaAllocator = .init(std.heap.c_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    c.bwp_clipboard_use("local.bwcui.harness.regress");
    if (app.screen != .locked) return fail("expected the lock screen (log in with the CLI first)");
    if (!unlock(pw)) return fail("unlock");
    if (!waitIdle(60)) return fail("sync");

    // ---- M6: header actions stay on screen whatever the name ----
    const Hdr = struct { name: []const u8, edit: bool, delete: bool };
    var hdrs: std.ArrayList(Hdr) = .empty;
    if (app.session.vault) |*v| {
        var names: std.ArrayList([]const u8) = .empty;
        for (v.ciphers) |*cph| if (!cph.deleted and std.mem.startsWith(u8, cph.plain_name, "regress:hdr")) names.append(a, a.dupe(u8, cph.plain_name) catch "") catch {};
        for (names.items) |n| {
            _ = selectNamed(n) orelse continue;
            hdrs.append(a, .{ .name = n[0..@min(n.len, 40)], .edit = onScreen("detail.edit"), .delete = onScreen("detail.delete") }) catch {};
        }
    }
    shot("regress-01-long-name.png");

    // ---- the detail rows of an item with very long values ----
    _ = selectNamed("regress:overcap") orelse return fail("no item regress:overcap");
    const rows_ok = onScreen("detail.copy.password") and onScreen("detail.copy.username") and onScreen("detail.edit");
    shot("regress-01b-long-values.png");

    // ---- m1: lock takes a copied secret off the pasteboard ----
    const copied_pw = if (onScreen("detail.copy.password")) copied(a, "detail.copy.password", null) else "";
    key(c.CUI_KEY_L, c.CUI_MOD_SUPER);
    _ = waitIdle(10);
    frames(5);
    const after_lock = if (c.bwp_clipboard_get()) |p| a.dupe(u8, std.mem.span(p)) catch "" else "";
    if (app.screen != .locked) return fail("⌘L did not lock");
    if (!unlock(pw)) return fail("unlock again");
    if (!waitIdle(60)) return fail("sync again");

    // ---- m3: Escape closes an unchanged editor ----
    key(c.CUI_KEY_N, c.CUI_MOD_SUPER);
    const new_opened = editorOpen();
    const new_unsaved = unsavedFlag();
    key(c.CUI_KEY_ESCAPE, 0);
    const esc_closed_clean = !editorOpen();
    if (app.editor != null) app.closeEditor();

    // ---- m3: with changes, Escape asks first ----
    _ = selectNamed("regress:overcap") orelse return fail("no item regress:overcap");
    key(c.CUI_KEY_E, c.CUI_MOD_SUPER);
    if (!editorOpen()) return fail("the item window did not open");
    replace("editor.username", "typed, never saved");
    const dirty_unsaved = unsavedFlag();
    key(c.CUI_KEY_ESCAPE, 0);
    const esc1_open = editorOpen();
    const esc1_msg = a.dupe(u8, editorError()) catch "";
    key(c.CUI_KEY_ESCAPE, 0);
    const esc2_closed = !editorOpen();
    if (app.editor != null) app.closeEditor();

    // ---- M1: editing an item with more than the old editor held ----
    _ = selectNamed("regress:overcap") orelse return fail("no item regress:overcap");
    key(c.CUI_KEY_E, c.CUI_MOD_SUPER);
    if (!editorOpen()) return fail("the item window did not open (overcap)");
    replace("editor.username", "overcap-user-2");
    shot("regress-02-overcap-edit.png");
    click("editor.save");
    if (!waitIdle(60)) return fail("save");
    const overcap_saved = !editorOpen();
    const overcap_err = a.dupe(u8, editorError()) catch "";
    if (app.editor != null) app.closeEditor();

    // ---- R2-01: custom fields past the 16th copy their own value ----
    const Copy = struct { field: []const u8, got: []const u8 };
    var field_copies: std.ArrayList(Copy) = .empty;
    _ = selectNamed("regress:fields20") orelse return fail("no item regress:fields20");
    for ([_][]const u8{ "fld15", "fld16", "fld17", "fld18", "fld19" }) |f| {
        const mark = std.fmt.allocPrint(a, "detail.copy.custom:{s}", .{f}) catch "";
        const got = if (scrollTo(mark)) copied(a, mark, null) else "(not on screen)";
        field_copies.append(a, .{ .field = f, .got = got }) catch {};
    }
    shot("regress-04-fields20.png");

    // ---- R2-02: copying an old password asks for the master password ----
    _ = selectNamed("regress:rp-history") orelse return fail("no item regress:rp-history");
    app.vault.show_history = true;
    frames(5);
    c.bwp_clipboard_use("local.bwcui.harness");
    c.bwp_clipboard_set("", 0, false, 0);
    const hist_on_screen = scrollTo("detail.copy.history0");
    if (hist_on_screen) click("detail.copy.history0");
    frames(5);
    const hist_reprompt = app.reprompt.open;
    const hist_clip = if (c.bwp_clipboard_get()) |p| a.dupe(u8, std.mem.span(p)) catch "" else "";
    shot("regress-05-history-reprompt.png");
    app.reprompt.close();
    frames(3);

    // ---- R2-06: the name field takes the keyboard on every ⌘N ----
    var autofocus: std.ArrayList([]const u8) = .empty;
    for (0..3) |i| {
        key(c.CUI_KEY_N, c.CUI_MOD_SUPER);
        frames(3);
        const want = std.fmt.allocPrint(a, "autofocus {d}", .{i}) catch "";
        typeText(want);
        autofocus.append(a, a.dupe(u8, editorName()) catch "") catch {};
        // discard: Esc asks, Esc again discards
        key(c.CUI_KEY_ESCAPE, 0);
        key(c.CUI_KEY_ESCAPE, 0);
        if (app.editor != null) app.closeEditor();
    }

    // ---- R2-03: Esc closes only what is on top ----
    _ = selectNamed("regress:overcap") orelse return fail("no item regress:overcap");
    key(c.CUI_KEY_E, c.CUI_MOD_SUPER);
    if (!editorOpen()) return fail("the item window did not open (esc layers)");
    if (!scrollTo("editor.folder")) return fail("editor.folder cannot be scrolled to");
    click("editor.folder");
    frames(10);
    shot("regress-07-select-open.png");
    key(c.CUI_KEY_ESCAPE, 0);
    const esc_select_editor_open = editorOpen();
    if (!esc_select_editor_open) reopenOvercap(); // (the defect: go on with the next check)
    _ = scrollTo("editor.generate");
    click("editor.generate");
    frames(5);
    const gen_opened = app.gen.open;
    key(c.CUI_KEY_ESCAPE, 0);
    frames(5);
    const esc_gen_closed = !app.gen.open;
    const esc_gen_editor_open = editorOpen();
    if (!esc_gen_editor_open) reopenOvercap();
    // the same with changes: the Esc that closes the generator does not arm the discard
    _ = scrollTo("editor.username");
    replace("editor.username", "changed before the generator");
    _ = scrollTo("editor.generate");
    click("editor.generate");
    frames(5);
    key(c.CUI_KEY_ESCAPE, 0);
    frames(5);
    const esc_gen_dirty_armed = discardArmed();
    const esc_gen_dirty_open = editorOpen();
    if (!esc_gen_dirty_open) {
        reopenOvercap();
        _ = scrollTo("editor.username");
        replace("editor.username", "changed again");
    }

    // ---- R2-04: changes after the warning need a new warning ----
    // from a fresh editor with one change
    reopenOvercap();
    _ = scrollTo("editor.username");
    replace("editor.username", "one change");
    key(c.CUI_KEY_ESCAPE, 0); // the warning
    const armed = discardArmed();
    _ = scrollTo("editor.username");
    replace("editor.username", "more work after the warning");
    key(c.CUI_KEY_ESCAPE, 0);
    const after_more_open = editorOpen();
    key(c.CUI_KEY_ESCAPE, 0);
    const then_discarded = !editorOpen();
    if (app.editor != null) app.closeEditor();

    // ---- R2-07: a long paste is kept whole ----
    const long_paste = a.alloc(u8, 3000) catch return fail("out of memory");
    @memset(long_paste, 'Q');
    long_paste[long_paste.len - 1] = '!';
    key(c.CUI_KEY_N, c.CUI_MOD_SUPER);
    if (!editorOpen()) return fail("⌘N (paste)");
    typeText("regress:paste");
    c.bwp_clipboard_use("local.bwcui.harness");
    c.bwp_clipboard_set(long_paste.ptr, long_paste.len, false, 0);
    click("editor.password");
    key(c.CUI_KEY_V, c.CUI_MOD_SUPER);
    const pasted_len = editorText(.password).len;
    click("editor.save");
    if (!waitIdle(60)) return fail("paste save");
    const paste_saved = !editorOpen();
    const paste_err = a.dupe(u8, editorError()) catch "";
    if (app.editor != null) app.closeEditor();
    c.bwp_clipboard_set("", 0, false, 0);

    // ---- R2-09: search folds case beyond ASCII ----
    search("PÄSSW");
    const search_upper = listed("regress:Pässwörd");
    search("pässw");
    const search_lower = listed("regress:Pässwörd");
    search("");

    // ---- R2-05: a lock that drops unsaved changes says so ----
    _ = selectNamed("regress:overcap") orelse return fail("no item regress:overcap");
    key(c.CUI_KEY_E, c.CUI_MOD_SUPER);
    if (!editorOpen()) return fail("the item window did not open (lock)");
    replace("editor.username", "typed, then locked");
    key(c.CUI_KEY_L, c.CUI_MOD_SUPER);
    _ = waitIdle(10);
    frames(5);
    const lock_from_editor = app.screen == .locked;
    if (!lock_from_editor) {
        // never type the master password into whatever is still open
        app.closeEditor();
        app.lockNow();
        _ = waitIdle(10);
        frames(5);
    }
    const lock_note_flag = app.lock.discarded_draft;
    const lock_note_shown = onScreen("lock.discarded");
    shot("regress-06-lock-discarded.png");
    if (!unlock(pw)) return fail("unlock (lock note)");
    if (!waitIdle(60)) return fail("sync (lock note)");
    const lock_note_cleared = !app.lock.discarded_draft;

    // ---- m5, R2-13: a save racing another client's edit is refused; on a
    // short window the footer stays reachable and "Discard and reload" works
    H = 760;
    frames(5);
    _ = selectNamed("regress:race") orelse return fail("no item regress:race");
    key(c.CUI_KEY_E, c.CUI_MOD_SUPER);
    if (!editorOpen()) return fail("the item window did not open (race)");
    const ready = std.fmt.allocPrint(a, "{s}/race-ready", .{out_dir}) catch "";
    const raced = std.fmt.allocPrint(a, "{s}/race-done", .{out_dir}) catch "";
    std.Io.Dir.cwd().writeFile(io, .{ .sub_path = ready, .data = "1" }) catch return fail("race-ready");
    if (!waitFile(raced, 120)) return fail("the script did not edit the race item");
    replace("editor.username", "set in the window (stale)");
    click("editor.save");
    if (!waitIdle(60)) return fail("race save");
    const race_open = editorOpen();
    const race_err = a.dupe(u8, editorError()) catch "";
    shot("regress-03-race.png");
    const race_save_on_screen = onScreen("editor.save");
    const race_reload_on_screen = onScreen("editor.reload");
    if (race_reload_on_screen) click("editor.reload");
    _ = waitIdle(60);
    frames(10);
    const reload_open = editorOpen();
    const reload_username = a.dupe(u8, editorText(.username)) catch "";
    if (app.editor != null) app.closeEditor();
    H = 900;

    var out: std.Io.Writer.Allocating = .init(a);
    std.json.Stringify.value(.{
        .headers = hdrs.items,
        .long_value_rows_on_screen = rows_ok,
        .copied_password_len = copied_pw.len,
        .clipboard_after_lock = after_lock,
        .new_editor_opened = new_opened,
        .new_editor_unsaved = new_unsaved,
        .esc_closes_unchanged = esc_closed_clean,
        .dirty_unsaved = dirty_unsaved,
        .esc_with_changes_keeps_open = esc1_open,
        .esc_with_changes_message = esc1_msg,
        .second_esc_discards = esc2_closed,
        .overcap_saved = overcap_saved,
        .overcap_error = overcap_err,
        .race_editor_open = race_open,
        .race_error = race_err,
        .race_save_on_screen = race_save_on_screen,
        .race_reload_on_screen = race_reload_on_screen,
        .reload_open = reload_open,
        .reload_username = reload_username,
        .field_copies = field_copies.items,
        .history_copy_on_screen = hist_on_screen,
        .history_copy_reprompt = hist_reprompt,
        .history_copy_clipboard = hist_clip,
        .autofocus = autofocus.items,
        .esc_select_editor_open = esc_select_editor_open,
        .generator_opened = gen_opened,
        .esc_generator_closed = esc_gen_closed,
        .esc_generator_editor_open = esc_gen_editor_open,
        .esc_generator_dirty_open = esc_gen_dirty_open,
        .esc_generator_dirty_armed = esc_gen_dirty_armed,
        .esc_armed = armed,
        .esc_after_more_edits_open = after_more_open,
        .esc_then_discarded = then_discarded,
        .pasted_len = pasted_len,
        .paste_saved = paste_saved,
        .paste_error = paste_err,
        .search_upper = search_upper,
        .search_lower = search_lower,
        .lock_note_flag = lock_note_flag,
        .lock_note_shown = lock_note_shown,
        .lock_note_cleared = lock_note_cleared,
        .lock_from_editor = lock_from_editor,
    }, .{}, &out.writer) catch return fail("json");
    const path = std.fmt.allocPrint(a, "{s}/regress.json", .{out_dir}) catch return;
    std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = out.written() }) catch return fail("write regress.json");
    c.bwp_clipboard_set("", 0, false, 0);
    c.bwp_clipboard_use(null);
    std.debug.print("regress: done\n", .{});
}

// ===================================================================== round 3

/// What a stretch of the window shows as text: columns (in points) that hold
/// ink, the first to the last of them, and the widest empty run between.
const Ink = struct { extent: f32 = 0, cover: f32 = 0, gap: f32 = 0, sum: u64 = 0 };

fn inkIn(r: c.cui_rect, pad_l: f32, pad_r: f32) Ink {
    const w = W * S;
    const h = H * S;
    const px = shot_buf orelse (std.heap.c_allocator.alloc(u8, w * h * 4) catch return .{});
    shot_buf = px;
    if (!c.cui_app_screenshot(capp, px.ptr, w, @intCast(h))) return .{};
    const s: f32 = S;
    const x0: usize = @intFromFloat(@max(0, (r.x + pad_l) * s));
    const x1: usize = @intFromFloat(@min(@as(f32, @floatFromInt(w)), (r.x + r.w - pad_r) * s));
    const y0: usize = @intFromFloat(@max(0, r.y * s));
    const y1: usize = @intFromFloat(@min(@as(f32, @floatFromInt(h)), (r.y + r.h) * s));
    if (x1 <= x0 + 2 or y1 <= y0) return .{};
    // the background: the stretch's most common color
    var counts: std.AutoHashMapUnmanaged(u32, u32) = .empty;
    defer counts.deinit(std.heap.c_allocator);
    var bg: [3]u8 = .{ 255, 255, 255 };
    var best: u32 = 0;
    for (y0..y1) |yy| for (x0..x1) |xx| {
        const p = px[(yy * w + xx) * 4 ..][0..3];
        const k = @as(u32, p[0]) << 16 | @as(u32, p[1]) << 8 | p[2];
        const e = counts.getOrPut(std.heap.c_allocator, k) catch continue;
        if (!e.found_existing) e.value_ptr.* = 0;
        e.value_ptr.* += 1;
        if (e.value_ptr.* > best) {
            best = e.value_ptr.*;
            bg = p.*;
        }
    };
    var first: ?usize = null;
    var last: usize = 0;
    var cols: usize = 0;
    var run: usize = 0;
    var gap: usize = 0;
    var sum: u64 = 0;
    for (x0..x1) |xx| {
        var any = false;
        for (y0..y1) |yy| {
            const p = px[(yy * w + xx) * 4 ..][0..3];
            var d: u32 = 0;
            for (0..3) |k| d += @abs(@as(i32, p[k]) - @as(i32, bg[k]));
            if (d > 90) {
                any = true;
                sum += d;
            }
        }
        if (any) {
            if (first != null and run > gap) gap = run;
            if (first == null) first = xx;
            last = xx;
            cols += 1;
            run = 0;
        } else run += 1;
    }
    const f = first orelse return .{};
    const ext = last - f + 1;
    return .{ .extent = @as(f32, @floatFromInt(ext)) / s, .cover = @as(f32, @floatFromInt(cols)) / @as(f32, @floatFromInt(ext)), .gap = @as(f32, @floatFromInt(gap)) / s, .sum = sum };
}

/// What the server sees after another client revoked this device: a
/// refresh token it refuses, and no access token.
fn expireSession() void {
    _ = waitIdle(30);
    const ses = &app.session;
    if (ses.refresh_token) |t| secure.free(ses.gpa, t);
    ses.refresh_token = ses.gpa.dupe(u8, "revoked-by-the-harness") catch null;
    if (ses.access_token) |t| secure.free(ses.gpa, t);
    ses.access_token = null;
    ses.access_expires = 0;
}

fn storeHas(a: std.mem.Allocator, name: []const u8) bool {
    const d = app.session.store.read(a, name) catch return false;
    return d != null;
}

/// <out-dir>/glyph-<i>.png: the stretch `r` of the last screenshot.
fn crop(r: c.cui_rect, i: usize) void {
    const px = shot_buf orelse return;
    const w = W * S;
    const x0: usize = @intFromFloat(@max(0, r.x * S));
    const y0: usize = @intFromFloat(@max(0, r.y * S));
    const cw: c_int = @intFromFloat(r.w * S);
    const ch: c_int = @intFromFloat(r.h * S);
    var pbuf: [512]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&pbuf, "{s}/glyph-{d}.png", .{ out_dir, i }, 0) catch return;
    _ = c.cui_write_png(path.ptr, px[(y0 * w + x0) * 4 ..].ptr, cw, ch, w * 4);
}

const Glyphs = struct { name: []const u8, title: Ink, search: Ink };

fn clearSearch() void {
    click("list.search");
    key(c.CUI_KEY_A, c.CUI_MOD_SUPER);
    key(c.CUI_KEY_BACKSPACE, 0);
    frames(5);
}

/// Checks for round 3 (qa/reports/r3), on items tests/gui-r3.sh prepared.
/// Writes <out-dir>/r3.json.
fn round3(pw: *const Masked) void {
    var arena: std.heap.ArenaAllocator = .init(std.heap.c_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    c.bwp_clipboard_use("local.bwcui.harness.r3");
    if (app.screen != .locked) return fail("expected the lock screen (log in with the CLI first)");
    if (!unlock(pw)) return fail("unlock");
    if (!waitIdle(60)) return fail("sync");

    // ---- R3-03: every script the samples list shows ink, in the item's
    // title (MEDIUM font) and typed into Search (BODY font)
    var glyphs: std.ArrayList(Glyphs) = .empty;
    const gpath = std.fmt.allocPrint(a, "{s}/glyphs.txt", .{out_dir}) catch return;
    const samples = std.Io.Dir.cwd().readFileAlloc(io, gpath, a, .limited(1 << 16)) catch "";
    var it = std.mem.splitScalar(u8, samples, '\n');
    while (it.next()) |name| {
        if (name.len == 0) continue;
        _ = selectNamed(name) orelse return failf("no item '{s}'", .{name});
        frames(3);
        var t = probe.find("detail.title") orelse return fail("no title");
        t.h *= 0.6; // the name's line, not the type under it
        const title = inkIn(t, 0, 0);
        crop(t, glyphs.items.len); // inkIn left the frame in shot_buf
        std.debug.print("r3: title rect {d:.0},{d:.0} {d:.0}x{d:.0}\n", .{ t.x, t.y, t.w, t.h });
        click("list.search");
        typeText(name);
        frames(5);
        var sr = probe.find("list.search") orelse return fail("no search");
        // inside the field's border
        sr.y += sr.h * 0.2;
        sr.h *= 0.6;
        const sink = inkIn(sr, 30, 30);
        clearSearch();
        glyphs.append(a, .{ .name = name, .title = title, .search = sink }) catch {};
    }
    shot("r3-glyphs.png");

    // ---- R3-04: queries typed into Search find their items
    const Found = struct { query: []const u8, name: []const u8, found: bool };
    var found: std.ArrayList(Found) = .empty;
    const spath = std.fmt.allocPrint(a, "{s}/searches.txt", .{out_dir}) catch return;
    const searches = std.Io.Dir.cwd().readFileAlloc(io, spath, a, .limited(1 << 16)) catch "";
    var sit = std.mem.splitScalar(u8, searches, '\n');
    while (sit.next()) |line| {
        const tab = std.mem.indexOfScalar(u8, line, '\t') orelse continue;
        click("list.search");
        typeText(line[0..tab]);
        frames(5);
        found.append(a, .{ .query = line[0..tab], .name = line[tab + 1 ..], .found = listed(line[tab + 1 ..]) }) catch {};
        clearSearch();
    }

    // ---- R3-05: card brands as Bitwarden stores them ("Amex" for American Express)
    _ = selectNamed("r3:amex") orelse return fail("no item r3:amex");
    key(c.CUI_KEY_E, c.CUI_MOD_SUPER);
    if (!editorOpen()) return fail("the item window did not open (r3:amex)");
    const amex_label = if (app.editor) |e| std.mem.span(edit_ui.brands[@intCast(e.brand)]) else "";
    if (app.editor != null) app.closeEditor();
    frames(5);
    _ = selectNamed("r3:visa") orelse return fail("no item r3:visa");
    key(c.CUI_KEY_E, c.CUI_MOD_SUPER);
    if (!editorOpen()) return fail("the item window did not open (r3:visa)");
    _ = scrollTo("editor.brand");
    click("editor.brand");
    key(c.CUI_KEY_DOWN, 0);
    key(c.CUI_KEY_DOWN, 0);
    key(c.CUI_KEY_ENTER, 0);
    frames(5);
    const visa_label = if (app.editor) |e| std.mem.span(edit_ui.brands[@intCast(e.brand)]) else "";
    click("editor.save");
    _ = waitIdle(60);
    frames(5);
    const visa_saved = !editorOpen();
    if (app.editor != null) app.closeEditor();

    // ---- R3-01: a re-prompted note shows and copies its text only after
    // the master password
    _ = selectNamed("r3:rp-note") orelse return fail("no item r3:rp-note");
    frames(5);
    const note_shown_before = onScreen("detail.notes.text");
    c.bwp_clipboard_use("local.bwcui.harness");
    c.bwp_clipboard_set("", 0, false, 0);
    const note_copy_on_screen = onScreen("detail.copy.notes");
    if (note_copy_on_screen) click("detail.copy.notes");
    frames(5);
    const note_copy_reprompt = app.reprompt.open;
    const note_clip_before = if (c.bwp_clipboard_get()) |p| a.dupe(u8, std.mem.span(p)) catch "" else "";
    shot("r3-01-note-reprompt.png");
    var note_clip_after: []const u8 = "";
    var note_shown_after = false;
    if (note_copy_reprompt) {
        pw.typeIn();
        key(c.CUI_KEY_ENTER, 0);
        _ = waitIdle(60);
        frames(5);
        note_clip_after = if (c.bwp_clipboard_get()) |p| a.dupe(u8, std.mem.span(p)) catch "" else "";
        note_shown_after = onScreen("detail.notes.text");
    }
    c.bwp_clipboard_set("", 0, false, 0);

    // ---- R3-02: an item of a "hide passwords" collection (viewPassword
    // false in the sync; set here as the server would) opens in the editor
    // without its secrets, and saving keeps them
    const hid = selectNamed("r3:hide") orelse return fail("no item r3:hide");
    if (app.session.vault) |*v| for (v.ciphers) |*cph| if (std.mem.eql(u8, cph.id, hid)) {
        cph.view_password = false;
    };
    frames(5);
    key(c.CUI_KEY_E, c.CUI_MOD_SUPER);
    if (!editorOpen()) return fail("the item window did not open (r3:hide)");
    shot("r3-02-hidden-editor.png");
    const hide_pw = a.dupe(u8, editorText(.password)) catch "";
    const hide_totp = a.dupe(u8, editorText(.totp)) catch "";
    var hide_custom: std.ArrayList([]const u8) = .empty;
    if (app.editor) |e| for (e.custom.items) |*f| hide_custom.append(a, a.dupe(u8, f.value.get()) catch "") catch {};
    const hide_generate = onScreen("editor.generate");
    replace("editor.username", "hide-user-2");
    click("editor.save");
    _ = waitIdle(60);
    frames(5);
    const hide_saved = !editorOpen();
    const hide_err = a.dupe(u8, editorError()) catch "";
    if (app.editor != null) app.closeEditor();

    // ---- R3-07: the item was deleted (purged, then trashed) elsewhere
    // while it was open in the editor
    const Gone = struct { err: []const u8, reload_offered: bool, after_editor: bool, after_selected: bool, after_filter: []const u8, listed: bool };
    var gone: [2]Gone = undefined;
    for ([_][]const u8{ "r3:purged", "r3:trashed" }, 0..) |nm, gi| {
        _ = selectNamed(nm) orelse return failf("no item {s}", .{nm});
        key(c.CUI_KEY_E, c.CUI_MOD_SUPER);
        if (!editorOpen()) return failf("the item window did not open ({s})", .{nm});
        const ready = std.fmt.allocPrint(a, "{s}/gone{d}-ready", .{ out_dir, gi }) catch "";
        const done = std.fmt.allocPrint(a, "{s}/gone{d}-done", .{ out_dir, gi }) catch "";
        std.Io.Dir.cwd().writeFile(io, .{ .sub_path = ready, .data = "1" }) catch return fail("gone-ready");
        if (!waitFile(done, 120)) return fail("the script did not delete the item");
        replace("editor.username", "edited after the delete");
        click("editor.save");
        _ = waitIdle(60);
        frames(5);
        const err = a.dupe(u8, editorError()) catch "";
        const offered = onScreen("editor.reload");
        if (offered) click("editor.reload");
        _ = waitIdle(60);
        frames(10);
        const st = &app.vault;
        gone[gi] = .{
            .err = err,
            .reload_offered = offered,
            .after_editor = editorOpen(),
            .after_selected = st.selected.len > 0,
            .after_filter = @tagName(st.filter),
            .listed = listed(nm),
        };
        shot(if (gi == 0) "r3-07-purged.png" else "r3-07-trashed.png");
        if (app.editor != null) app.closeEditor();
        app.vault.filter = .all;
        frames(5);
    }

    // ---- R3-06: the session ends on the server's side (a refresh token it
    // refuses) while an edit is open: logging in again keeps the edit and
    // the offline copy
    _ = selectNamed("r3:expire") orelse return fail("no item r3:expire");
    key(c.CUI_KEY_E, c.CUI_MOD_SUPER);
    if (!editorOpen()) return fail("the item window did not open (r3:expire)");
    replace("editor.username", "expire-user-2");
    expireSession();
    click("editor.save");
    _ = waitIdle(60);
    frames(10);
    shot("r3-06-expired-save.png");
    const exp_relogin = onScreen("relogin.password");
    const exp_screen = @tagName(app.screen);
    const exp_editor_kept = editorOpen();
    const exp_cache_kept = storeHas(a, "account.json") and storeHas(a, "vault.json");
    var exp_after_editor = false;
    var exp_after_username: []const u8 = "";
    var exp_saved = false;
    if (exp_relogin) {
        click("relogin.password");
        pw.typeIn();
        key(c.CUI_KEY_ENTER, 0);
        _ = waitIdle(90);
        frames(10);
        exp_after_editor = editorOpen();
        exp_after_username = a.dupe(u8, editorText(.username)) catch "";
        if (exp_after_editor) {
            click("editor.save");
            _ = waitIdle(60);
            frames(5);
            exp_saved = !editorOpen();
        }
    }
    if (app.editor != null) app.closeEditor();
    // a sync finds the session over; "Log out" leads to the login screen
    // and leaves the offline copy for an offline unlock
    expireSession();
    app.syncNow();
    _ = waitIdle(60);
    frames(10);
    const sync_relogin = onScreen("relogin.password");
    if (sync_relogin) click("relogin.logout");
    _ = waitIdle(30);
    frames(5);
    const sync_cancel_screen = @tagName(app.screen);
    const sync_cache_kept = storeHas(a, "account.json") and storeHas(a, "vault.json");

    var out: std.Io.Writer.Allocating = .init(a);
    std.json.Stringify.value(.{
        .gone = gone,
        .expire_relogin_offered = exp_relogin,
        .expire_screen = exp_screen,
        .expire_editor_kept = exp_editor_kept,
        .expire_cache_kept = exp_cache_kept,
        .expire_after_editor = exp_after_editor,
        .expire_after_username = exp_after_username,
        .expire_saved = exp_saved,
        .sync_relogin_offered = sync_relogin,
        .sync_cancel_screen = sync_cancel_screen,
        .sync_cache_kept = sync_cache_kept,
        .hide_password = hide_pw,
        .hide_totp = hide_totp,
        .hide_custom = hide_custom.items,
        .hide_generate = hide_generate,
        .hide_saved = hide_saved,
        .hide_error = hide_err,
        .glyphs = glyphs.items,
        .amex_label = amex_label,
        .visa_changed_to = visa_label,
        .visa_saved = visa_saved,
        .searches = found.items,
        .note_shown_before = note_shown_before,
        .note_copy_on_screen = note_copy_on_screen,
        .note_copy_reprompt = note_copy_reprompt,
        .note_clip_before = note_clip_before,
        .note_clip_after = note_clip_after,
        .note_shown_after = note_shown_after,
    }, .{}, &out.writer) catch return fail("json");
    const path = std.fmt.allocPrint(a, "{s}/r3.json", .{out_dir}) catch return;
    std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = out.written() }) catch return fail("write r3.json");
    c.bwp_clipboard_set("", 0, false, 0);
    c.bwp_clipboard_use(null);
    std.debug.print("r3: done\n", .{});
}

fn touch(name: []const u8) void {
    var b: [512]u8 = undefined;
    const path = std.fmt.bufPrint(&b, "{s}/{s}", .{ out_dir, name }) catch return;
    std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = "" }) catch {};
}

fn waitFor(name: []const u8) bool {
    var b: [512]u8 = undefined;
    const path = std.fmt.bufPrint(&b, "{s}/{s}", .{ out_dir, name }) catch return false;
    return waitFile(path, 120);
}

/// A background sync as the window gaining focus starts one, `ago_ms`
/// after the last; returns the syncs it completed.
fn focusSync(ago_ms: i64) u32 {
    const before = app.syncs;
    app.sync_started_ms -= ago_ms;
    c.bwp_test_post_events(c.BWP_EV_FOCUSED);
    frames(3);
    _ = waitIdle(60);
    frames(3);
    return app.syncs - before;
}

fn statusText(a: std.mem.Allocator) []const u8 {
    frames(2);
    return a.dupe(u8, probe.text("status.sync") orelse "") catch "";
}

/// Times in the Mac's zone and background sync (tests/gui-r4.sh), on the
/// items the script prepared; it renames and deletes items on cue (files in
/// <out-dir>). Writes <out-dir>/r4.json.
fn round4(pw: *const Masked) void {
    var arena: std.heap.ArenaAllocator = .init(std.heap.c_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    if (app.screen != .locked) return fail("expected the lock screen (log in with the CLI first)");
    if (!unlock(pw)) return fail("unlock");
    if (!waitIdle(60)) return fail("sync");
    const unlock_syncs = app.syncs;

    // ---- times: the zone the harness started in (TZ), then another one
    // set while the window is open
    _ = selectNamed("r4 time") orelse return fail("no item 'r4 time'");
    app.vault.show_history = true;
    frames(5);
    const v = &(app.session.vault orelse return fail("no vault"));
    var iso_upd: []const u8 = "";
    var iso_cre: []const u8 = "";
    var iso_hist: []const u8 = "";
    for (v.ciphers) |*cph| if (app.vault.selected.eql(cph.id)) {
        iso_upd = a.dupe(u8, cph.revision_date) catch "";
        iso_cre = a.dupe(u8, cph.creation_date) catch "";
        if (cph.history.len > 0) iso_hist = a.dupe(u8, cph.history[0].last_used) catch "";
    };
    _ = scrollTo("detail.meta:Updated");
    const upd1 = a.dupe(u8, probe.text("detail.meta:Updated") orelse "") catch "";
    const cre1 = a.dupe(u8, probe.text("detail.meta:Created") orelse "") catch "";
    const hist1 = a.dupe(u8, probe.text("detail.history.date0") orelse "") catch "";
    c.harness_set_timezone("America/St_Johns");
    frames(3);
    const upd2 = a.dupe(u8, probe.text("detail.meta:Updated") orelse "") catch "";

    // ---- background sync
    const gap = App.sync_gap_ms;
    const in_gap = focusSync(0);
    // changed elsewhere while the window was in the background: the
    // selection stays on the item, under its new name
    const keep_id = a.dupe(u8, selectNamed("r4 keep") orelse return fail("no item 'r4 keep'")) catch "";
    const active0 = app.last_active_ms;
    const toasts0 = probe.toasts;
    touch("ready-rename");
    if (!waitFor("renamed")) return fail("the script did not rename");
    const after_gap = focusSync(gap);
    const kept = app.vault.selected.eql(keep_id);
    const kept_name = a.dupe(u8, selectedName()) catch "";
    const listed_renamed = listed("r4 keep renamed");
    const quiet_ok = probe.toasts == toasts0;
    const active_same = app.last_active_ms == active0;

    // while the window keeps focus: every sync_every_ms
    c.bwp_test_force_key(0);
    const not_key = focusSyncNoEvent(App.sync_every_ms);
    c.bwp_test_force_key(1);
    const key_due = focusSyncNoEvent(App.sync_every_ms);
    const key_early = focusSyncNoEvent(App.sync_every_ms / 2);
    c.bwp_test_force_key(0);

    // the server unreachable: the status line says so, no toast; Retry
    const status_ok = statusText(a);
    const saved_env = app.session.env;
    app.session.env = core.api.Env.fromBase(app.session.gpa, "https://127.0.0.1:9") catch return fail("env");
    const toasts1 = probe.toasts;
    _ = focusSync(gap);
    const status_failed = statusText(a);
    const fail_toasts = probe.toasts - toasts1;
    const err_text = a.dupe(u8, std.mem.sliceTo(&app.sync_error, 0)) catch "";
    app.session.env = saved_env;
    const retry_shown = onScreen("status.retry");
    if (retry_shown) click("status.retry");
    _ = waitIdle(60);
    const status_retried = statusText(a);

    // the selected item deleted elsewhere
    _ = selectNamed("r4 gone") orelse return fail("no item 'r4 gone'");
    touch("ready-delete");
    if (!waitFor("deleted")) return fail("the script did not delete");
    _ = focusSync(gap);
    const gone_selected = a.dupe(u8, selectedName()) catch "";

    // locked: nothing, focus or not
    app.lockNow();
    frames(3);
    const s_locked = app.syncs;
    c.bwp_test_force_key(1);
    app.sync_started_ms -= App.sync_every_ms;
    c.bwp_test_post_events(c.BWP_EV_FOCUSED);
    frames(10);
    sleepMs(300);
    frames(5);
    const locked_syncs = app.syncs - s_locked;
    const locked_idle = app.worker.idle();
    c.bwp_test_force_key(-1);

    var out: std.Io.Writer.Allocating = .init(a);
    std.json.Stringify.value(.{
        .iso_updated = iso_upd,
        .iso_created = iso_cre,
        .iso_history = iso_hist,
        .updated = upd1,
        .created = cre1,
        .history = hist1,
        .updated_after_tz = upd2,
        .unlock_syncs = unlock_syncs,
        .focus_in_gap = in_gap,
        .focus_after_gap = after_gap,
        .selection_kept = kept,
        .selected_name = kept_name,
        .listed_renamed = listed_renamed,
        .no_toast = quiet_ok,
        .activity_untouched = active_same,
        .key_not = not_key,
        .key_due = key_due,
        .key_early = key_early,
        .status_ok = status_ok,
        .status_failed = status_failed,
        .fail_toasts = fail_toasts,
        .sync_error = err_text,
        .retry_shown = retry_shown,
        .status_retried = status_retried,
        .gone_selected = gone_selected,
        .locked_syncs = locked_syncs,
        .locked_idle = locked_idle,
    }, .{ .whitespace = .indent_2 }, &out.writer) catch return fail("json");
    const path = std.fmt.allocPrint(a, "{s}/r4.json", .{out_dir}) catch return;
    std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = out.written() }) catch return fail("write r4.json");
}

/// Frames with no event, the last sync `ago_ms` ago: the syncs completed.
fn focusSyncNoEvent(ago_ms: i64) u32 {
    const before = app.syncs;
    app.sync_started_ms = app.nowMsPub() - ago_ms;
    frames(3);
    _ = waitIdle(60);
    frames(3);
    return app.syncs - before;
}

/// Wheel over the sidebar until the widget is wholly inside its scroll area
/// (above the status line), down (dir < 0) or up (dir > 0).
fn sidebarScrollTo(name: []const u8, dir: f32) bool {
    return wheelUntil(name, 100, @as(f32, @floatFromInt(H)) / 2, dir, "status.lock");
}

/// Wheel at (mx, my) until the widget is laid out wholly on screen, below
/// y 60 and above the widget `floor` (if any); dir < 0 scrolls down.
fn wheelUntil(name: []const u8, mx: f32, my: f32, dir: f32, floor: ?[]const u8) bool {
    var i: usize = 0;
    while (i < 400) : (i += 1) {
        frames(2);
        if (probe.find(name)) |r| {
            const bottom: f32 = if (floor) |f| (if (probe.find(f)) |q| q.y - 2 else return false) else @floatFromInt(H);
            if (r.h > 0 and r.y >= 60 and r.y + r.h <= bottom) return true;
        }
        c.cui_input_mouse_move(ui, mx, my);
        step();
        c.cui_input_scroll(ui, 0, dir * 3);
        settle(name);
    }
    return false;
}

/// Frames until the widget stops moving (CUI animates scrolling).
fn settle(name: []const u8) void {
    var last: f32 = -1e9;
    var i: usize = 0;
    while (i < 120) : (i += 1) {
        step();
        const y = if (probe.find(name)) |r| r.y else -1e9;
        if (y == last) return;
        last = y;
    }
}

/// The sidebar with many folders (tests/gui-sidebar.sh): every filter
/// reachable by scrolling, the status line and Lock in place, the scroll
/// position kept over a sync, long names inside the sidebar, and the
/// Folders dialog's list. Writes <out-dir>/sidebar.json.
fn sidebarChecks(pw: *const Masked) void {
    var arena: std.heap.ArenaAllocator = .init(std.heap.c_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    if (app.screen != .locked) return fail("expected the lock screen (log in with the CLI first)");
    if (!unlock(pw)) return fail("unlock");
    if (!waitIdle(60)) return fail("sync");
    frames(5);
    const v = &(app.session.vault orelse return fail("no vault"));
    const nf = v.folders.len;
    if (nf == 0) return fail("no folders");
    // copies: a sync frees the vault these point into
    const last_id = a.dupe(u8, v.folders[nf - 1].id) catch return;
    const last_name = a.dupe(u8, v.folders[nf - 1].name) catch return;
    const last_mark = std.fmt.allocPrint(a, "nav:{s}", .{last_name[0..@min(last_name.len, 59)]}) catch return;
    var long_mark: []const u8 = "";
    for (v.folders) |f| if (f.name.len > 80) {
        long_mark = std.fmt.allocPrint(a, "nav:{s}", .{f.name[0..59]}) catch "";
    };
    shot("sb-top.png");
    const top_all = onScreen("nav:All items");
    const trash_at_start = onScreen("nav:Trash");
    const status_at_start = onScreen("status.lock");

    // a frame's cost with every folder laid out
    const t0 = std.Io.Clock.awake.now(io).toNanoseconds();
    frames(60);
    const frame_us = @divFloor(std.Io.Clock.awake.now(io).toNanoseconds() - t0, 60 * 1000);

    // down to the end: Trash, above the status line, which stays put
    const status0 = probe.find("status.lock") orelse return fail("no status line");
    const trash_reached = sidebarScrollTo("nav:Trash", -1);
    shot("sb-bottom.png");
    const status1 = probe.find("status.lock") orelse return fail("no status line");
    const status_still = status1.y == status0.y and onScreen("status.lock");
    // more wheel past the end: Trash stays at the bottom, no blank space
    const trash_before = probe.find("nav:Trash").?;
    for (0..30) |_| {
        c.cui_input_scroll(ui, 0, -10);
        frames(2);
    }
    settle("nav:Trash");
    const trash_after = probe.find("nav:Trash") orelse trash_before;
    const no_overscroll = @abs(trash_after.y - trash_before.y) < 1;

    // the last folder: click it, then a sync keeps the scroll position
    const last_reached = sidebarScrollTo(last_mark, 1) or sidebarScrollTo(last_mark, -1);
    if (last_reached) click(last_mark);
    frames(5);
    const filtered = app.vault.filter == .folder and app.vault.filter_id.eql(last_id);
    const before_sync = probe.find(last_mark) orelse c.cui_rect{};
    app.syncNow();
    _ = waitIdle(60);
    frames(5);
    const after_sync = probe.find(last_mark) orelse c.cui_rect{};
    const scroll_kept = @abs(after_sync.y - before_sync.y) < 1;
    const still_filtered = app.vault.filter == .folder and app.vault.filter_id.eql(last_id);

    // a long name stays inside the sidebar (232 px)
    var long_fits = true;
    var long_w: f32 = 0;
    if (long_mark.len > 0) {
        _ = sidebarScrollTo(long_mark, 1);
        if (probe.find(long_mark)) |r| {
            long_w = r.w;
            long_fits = r.x >= 0 and r.x + r.w <= 232;
        } else long_fits = false;
    }
    shot("sb-long.png");

    // back to the top
    const top_back = sidebarScrollTo("nav:All items", 1);

    // the Folders dialog lists them all in its own scroll area
    app.folders_ui.open = true;
    frames(5);
    var dmark_buf: [32]u8 = undefined;
    const dmark = std.fmt.bufPrint(&dmark_buf, "folders.rename{d}", .{nf - 1}) catch "";
    // rows outside its scroll area are not laid out: wheel over the list
    var dialog_last = false;
    frames(20);
    if (probe.find("folders.rename0")) |r0| {
        dialog_last = wheelUntil(dmark, r0.x - 100, r0.y + 20, -1, null);
    }
    shot("sb-dialog.png");
    app.folders_ui.open = false;
    frames(3);

    var out: std.Io.Writer.Allocating = .init(a);
    std.json.Stringify.value(.{
        .folders = nf,
        .top_all = top_all,
        .trash_at_start = trash_at_start,
        .status_at_start = status_at_start,
        .frame_us = frame_us,
        .trash_reached = trash_reached,
        .status_still = status_still,
        .no_overscroll = no_overscroll,
        .last_reached = last_reached,
        .filtered = filtered,
        .scroll_kept = scroll_kept,
        .still_filtered = still_filtered,
        .long_fits = long_fits,
        .long_w = long_w,
        .top_back = top_back,
        .dialog_last = dialog_last,
    }, .{ .whitespace = .indent_2 }, &out.writer) catch return fail("json");
    const path = std.fmt.allocPrint(a, "{s}/sidebar.json", .{out_dir}) catch return;
    std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = out.written() }) catch return fail("write sidebar.json");
}

// ---- Touch ID: the real Secure Enclave, a wrapper that can stand in for
// the user canceling or a locked-out sensor
var inject: core.touchid.AgreeError!void = {};
var real_enclave: core.touchid.Enclave = undefined;
fn injectingAgree(blob: []const u8, peer: *const [65]u8, reason: [*:0]const u8, out: *[32]u8) core.touchid.AgreeError!void {
    try inject;
    return real_enclave.agree(blob, peer, reason, out);
}

fn enrolledOnDisk() bool {
    return core.touchid.enrolled(&app.session);
}

fn touchIdUnlock() bool {
    if (!onScreen("lock.touchid")) return false;
    click("lock.touchid");
    _ = waitIdle(60);
    frames(5);
    return app.screen == .vault;
}

fn lockErr(a: std.mem.Allocator) []const u8 {
    return a.dupe(u8, if (app.lock.err.get()) |e| std.mem.span(e) else "") catch "";
}

/// Touch ID unlock (tests/gui-touchid.sh). Writes <out-dir>/touchid.json.
fn touchIdChecks(pw: *const Masked) void {
    var arena: std.heap.ArenaAllocator = .init(std.heap.c_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    if (app.screen != .locked) return fail("expected the lock screen (log in with the CLI first)");
    real_enclave = app.worker.enclave orelse return fail("no Secure Enclave");
    app.worker.enclave = .{ .enroll = real_enclave.enroll, .agree = injectingAgree };
    const button_before = onScreen("lock.touchid");
    if (!unlock(pw)) return fail("unlock");
    if (!waitIdle(60)) return fail("sync");

    // turn it on in Settings
    app.settings_ui.open = true;
    frames(5);
    const toggle_shown = onScreen("settings.touchid");
    if (toggle_shown) click("settings.touchid");
    _ = waitIdle(30);
    frames(5);
    const on_after_toggle = enrolledOnDisk() and app.touchid_enrolled;
    app.settings_ui.open = false;
    frames(3);

    // lock, then Touch ID: the vault, then a sync
    var key_bytes: [64]u8 = undefined;
    app.session.user_key.?.toBytes(&key_bytes);
    const key_masked = Masked.fromCopy(&key_bytes);
    core.secure.zero(&key_bytes);
    app.lockNow();
    _ = waitIdle(30);
    frames(5);
    const button_shown = onScreen("lock.touchid");
    const syncs0 = app.syncs;
    const unlocked = touchIdUnlock();
    _ = waitIdle(60);
    frames(5);
    const synced = app.syncs > syncs0;
    var items: usize = 0;
    if (app.session.vault) |*v| items = v.ciphers.len;

    // a re-prompted item still asks for the master password
    var reprompt_asked = false;
    if (app.session.vault) |*v| for (v.ciphers) |*cph| if (cph.reprompt and !cph.deleted) {
        app.vault.select(cph.id);
        frames(5);
        vv.requestSecret(app, cph, .edit);
        frames(5);
        reprompt_asked = app.reprompt.open and app.editor == null;
        app.reprompt.open = false;
        frames(3);
        break;
    };

    // after lock, the user key is gone from memory
    app.lockNow();
    _ = waitIdle(30);
    frames(10);
    secure.scrubStack(256 * 1024);
    const key_hits = key_masked.scan("user key");

    // canceled: still locked, no error, still enrolled
    inject = error.TouchIdCanceled;
    const cancel_unlocked = touchIdUnlock();
    const cancel_err = lockErr(a);
    const cancel_kept = enrolledOnDisk();
    // locked out: a message, still enrolled
    inject = error.TouchIdLockout;
    _ = touchIdUnlock();
    const lockout_err = lockErr(a);
    const lockout_kept = enrolledOnDisk();
    inject = {};

    // a damaged file: refused, deleted, the button gone; the password works
    var dmg_err: []const u8 = "";
    var dmg_deleted = false;
    var dmg_button = true;
    var dmg_pw_unlock = false;
    if (app.session.store.read(a, core.touchid.file) catch null) |data| {
        const i = std.mem.indexOf(u8, data, "\"wrapped\":\"2.") orelse 0;
        if (i > 0) data[i + 16] = if (data[i + 16] == 'A') 'B' else 'A';
        app.session.store.write(core.touchid.file, data) catch {};
        _ = touchIdUnlock();
        dmg_err = lockErr(a);
        dmg_deleted = !enrolledOnDisk();
        dmg_button = onScreen("lock.touchid");
        dmg_pw_unlock = unlock(pw) and waitIdle(60);
    }

    // on again, then off in Settings: the file goes
    app.settings_ui.open = true;
    frames(5);
    if (onScreen("settings.touchid")) click("settings.touchid");
    _ = waitIdle(30);
    frames(5);
    const on_again = enrolledOnDisk();
    if (onScreen("settings.touchid")) click("settings.touchid");
    _ = waitIdle(30);
    frames(5);
    const off_deleted = !enrolledOnDisk() and !app.touchid_enrolled;
    // and on once more, then Log out: gone with the account
    if (onScreen("settings.touchid")) click("settings.touchid");
    _ = waitIdle(30);
    frames(5);
    const on_third = enrolledOnDisk();
    app.settings_ui.open = false;
    app.logout(null);
    _ = waitIdle(30);
    frames(5);
    const logout_deleted = !enrolledOnDisk();

    var out: std.Io.Writer.Allocating = .init(a);
    std.json.Stringify.value(.{
        .available = true,
        .button_before_enroll = button_before,
        .toggle_shown = toggle_shown,
        .on_after_toggle = on_after_toggle,
        .button_shown = button_shown,
        .unlocked = unlocked,
        .synced = synced,
        .items = items,
        .reprompt_asked = reprompt_asked,
        .key_hits_after_lock = key_hits,
        .cancel_unlocked = cancel_unlocked,
        .cancel_err = cancel_err,
        .cancel_kept = cancel_kept,
        .lockout_err = lockout_err,
        .lockout_kept = lockout_kept,
        .damaged_err = dmg_err,
        .damaged_deleted = dmg_deleted,
        .damaged_button = dmg_button,
        .damaged_password_unlock = dmg_pw_unlock,
        .on_again = on_again,
        .off_deleted = off_deleted,
        .on_third = on_third,
        .logout_deleted = logout_deleted,
    }, .{ .whitespace = .indent_2 }, &out.writer) catch return fail("json");
    const path = std.fmt.allocPrint(a, "{s}/touchid.json", .{out_dir}) catch return;
    std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = out.written() }) catch return fail("write touchid.json");
}

// ===================================================================== round 5

const worker_mod = @import("worker.zig");

fn lastToast(a: std.mem.Allocator) []const u8 {
    return a.dupe(u8, probe.last_toast[0..probe.last_toast_len]) catch "";
}

fn clipboard(a: std.mem.Allocator) []const u8 {
    return if (c.bwp_clipboard_get()) |p| a.dupe(u8, std.mem.span(p)) catch "" else "";
}

/// Start a sync that stays in flight until `releaseSync`.
fn holdSync() bool {
    worker_mod.hold_sync.store(true, .release);
    app.syncNow();
    frames(3);
    return app.busyWith(.sync);
}

fn releaseSync() void {
    worker_mod.hold_sync.store(false, .release);
    _ = waitIdle(60);
    frames(5);
}

fn cipherNamed(name: []const u8) ?*core.vault.Cipher {
    const v = &(app.session.vault orelse return null);
    for (v.ciphers) |*cph| if (!cph.deleted and std.mem.eql(u8, cph.plain_name, name)) return cph;
    return null;
}

/// Round-4 findings, as the owner (tests/gui-r5.sh): values with NUL
/// characters, work started while a sync runs, Touch ID's file gone, Log
/// out on the lock screen, the login form's email message. Writes
/// <out-dir>/r5.json.
fn round5(pw: *const Masked) void {
    var arena: std.heap.ArenaAllocator = .init(std.heap.c_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    c.bwp_clipboard_use("local.bwcui.harness.r5");
    if (app.screen != .locked) return fail("expected the lock screen (log in with the CLI first)");
    if (!unlock(pw)) return fail("unlock");
    if (!waitIdle(60)) return fail("sync");
    frames(5);

    // ---- R4-02: values with a NUL character cannot be held by the editor
    var nul_opened = true;
    var nul_toast: []const u8 = "";
    if (selectNamed("r5 nul") == null) return fail("no item r5 nul");
    key(c.CUI_KEY_E, c.CUI_MOD_SUPER);
    frames(10);
    nul_opened = app.editor != null;
    nul_toast = lastToast(a);
    if (app.editor != null) app.closeEditor();
    probe.last_toast_len = 0;
    var nulname_opened = true;
    var nulname_toast: []const u8 = "";
    if (selectNamed("\x00r5 nulname") == null) return fail("no item \\0r5 nulname");
    key(c.CUI_KEY_E, c.CUI_MOD_SUPER);
    frames(10);
    nulname_opened = app.editor != null;
    nulname_toast = lastToast(a);
    if (app.editor != null) app.closeEditor();
    // the toasts expire (3 s of frames) before anything is clicked under them
    frames(200);

    // ---- a save started while a background sync runs waits for it; a
    // successful save clears an earlier "Sync failed"
    if (selectNamed("r5 plain") == null) return fail("no item r5 plain");
    key(c.CUI_KEY_E, c.CUI_MOD_SUPER);
    frames(10);
    if (app.editor == null) return fail("editor for r5 plain");
    replace("editor.notes", "held");
    const save_held = holdSync();
    click("editor.save");
    frames(5);
    const save_err = a.dupe(u8, editorError()) catch "";
    const save_waiting = app.editor != null and app.busyWith(.update);
    probe.last_toast_len = 0;
    releaseSync();
    _ = waitIdle(60);
    frames(5);
    const save_closed = app.editor == null;
    const save_toast = lastToast(a);
    // a failed sync, then a save that works (and syncs): the status line
    // has no reason to say "Sync failed" any more
    core.store.copyZ(&app.sync_error, "The server could not be reached.");
    var sync_failed_cleared = false;
    if (selectNamed("r5 plain") != null) {
        key(c.CUI_KEY_E, c.CUI_MOD_SUPER);
        frames(10);
        if (app.editor != null) {
            replace("editor.notes", "after");
            click("editor.save");
            _ = waitIdle(60);
            frames(5);
            sync_failed_cleared = app.editor == null and app.sync_error[0] == 0;
        }
    }

    // ---- Move to trash confirmed while a sync runs
    if (selectNamed("r5 trash") == null) return fail("no item r5 trash");
    const trash_held = holdSync();
    var trash_ok_enabled = false;
    if (onScreen("detail.delete")) {
        click("detail.delete");
        frames(5);
        if (app.confirm.open) {
            click("confirm.ok");
            frames(5);
            trash_ok_enabled = !app.confirm.open;
        }
    }
    releaseSync();
    _ = waitIdle(60);
    frames(5);
    const trash_gone = cipherNamed("r5 trash") == null;

    // ---- the re-prompt confirmed while a sync runs
    c.bwp_clipboard_set("", 0, false, 0);
    if (selectNamed("r5 reprompt") == null) return fail("no item r5 reprompt");
    const rp_held = holdSync();
    key(c.CUI_KEY_P, c.CUI_MOD_SUPER);
    frames(5);
    const rp_asked = app.reprompt.open;
    if (rp_asked) {
        pw.typeIn();
        key(c.CUI_KEY_ENTER, 0);
        frames(5);
    }
    const rp_err = a.dupe(u8, std.mem.sliceTo(&app.reprompt.err, 0)) catch "";
    releaseSync();
    _ = waitIdle(60);
    frames(10);
    const rp_copied = clipboard(a);
    c.bwp_clipboard_set("", 0, false, 0);

    // ---- Touch ID switched on while a sync runs
    var tid_on = false;
    var tid_toast: []const u8 = "";
    if (app.touchid_available) {
        app.settings_ui.open = true;
        frames(5);
        _ = holdSync();
        probe.last_toast_len = 0;
        if (onScreen("settings.touchid")) click("settings.touchid");
        frames(5);
        releaseSync();
        _ = waitIdle(30);
        frames(5);
        tid_on = enrolledOnDisk() and app.touchid_enrolled;
        tid_toast = lastToast(a);
        app.settings_ui.open = false;
        frames(3);
    }

    // ---- R4-03: Touch ID's file removed behind the app's back
    var gone_err: []const u8 = "";
    var gone_button = true;
    if (tid_on) {
        app.lockNow();
        _ = waitIdle(30);
        frames(5);
        app.session.store.delete(core.touchid.file);
        _ = touchIdUnlock();
        gone_err = lockErr(a);
        gone_button = onScreen("lock.touchid");
    } else {
        app.lockNow();
        _ = waitIdle(30);
        frames(5);
    }

    // ---- Log out on the lock screen asks first
    const logout_on_screen = onScreen("lock.logout");
    if (logout_on_screen) click("lock.logout");
    frames(5);
    const logout_asked = app.screen == .locked and app.confirm.open;
    const account_kept = storeHas(a, "account.json");
    var logged_out = false;
    if (logout_asked and onScreen("confirm.ok")) {
        click("confirm.ok");
        _ = waitIdle(30);
        frames(5);
        logged_out = app.screen == .login and !storeHas(a, "account.json");
    } else {
        app.logout(null);
        _ = waitIdle(30);
        frames(5);
    }

    // ---- the email field's messages
    replace("login.email", "not-an-email");
    replace("login.password", "x");
    click("login.submit");
    frames(5);
    const email_bad = a.dupe(u8, if (app.login.err.get()) |e| std.mem.span(e) else "") catch "";
    replace("login.email", " ");
    click("login.submit");
    frames(5);
    const email_empty = a.dupe(u8, if (app.login.err.get()) |e| std.mem.span(e) else "") catch "";

    var out: std.Io.Writer.Allocating = .init(a);
    std.json.Stringify.value(.{
        .nul_opened = nul_opened,
        .nul_toast = nul_toast,
        .nulname_opened = nulname_opened,
        .nulname_toast = nulname_toast,
        .save_held = save_held,
        .save_err = save_err,
        .save_waiting = save_waiting,
        .save_closed = save_closed,
        .save_toast = save_toast,
        .sync_failed_cleared = sync_failed_cleared,
        .trash_held = trash_held,
        .trash_ok_enabled = trash_ok_enabled,
        .trash_gone = trash_gone,
        .rp_held = rp_held,
        .rp_asked = rp_asked,
        .rp_err = rp_err,
        .rp_copied = rp_copied,
        .touchid_available = app.touchid_available,
        .tid_on = tid_on,
        .tid_toast = tid_toast,
        .gone_err = gone_err,
        .gone_button = gone_button,
        .logout_on_screen = logout_on_screen,
        .logout_asked = logout_asked,
        .account_kept = account_kept,
        .logged_out = logged_out,
        .email_bad = email_bad,
        .email_empty = email_empty,
    }, .{ .whitespace = .indent_2 }, &out.writer) catch return fail("json");
    const path = std.fmt.allocPrint(a, "{s}/r5.json", .{out_dir}) catch return;
    std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = out.written() }) catch return fail("write r5.json");
    c.bwp_clipboard_set("", 0, false, 0);
    c.bwp_clipboard_use(null);
}

/// Round-4 findings, as the org member of tests/fixtures/add_member.py
/// (tests/gui-r5.sh): copy shortcuts on a hidden-passwords item, a hidden
/// card's list line, favorite and folder of a read-only item. Writes
/// <out-dir>/r5m.json.
fn round5Member(pw: *const Masked) void {
    var arena: std.heap.ArenaAllocator = .init(std.heap.c_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    c.bwp_clipboard_use("local.bwcui.harness.r5m");
    if (app.screen != .locked) return fail("expected the lock screen (log in with the CLI first)");
    if (!unlock(pw)) return fail("unlock");
    if (!waitIdle(60)) return fail("sync");
    frames(5);

    // ---- R4-01: nothing the organization hides reaches the clipboard
    if (selectNamed("r5m hide") == null) return fail("no item r5m hide");
    c.bwp_clipboard_set("", 0, false, 0);
    key(c.CUI_KEY_P, c.CUI_MOD_SUPER);
    frames(5);
    const copy_p = clipboard(a);
    key(c.CUI_KEY_T, c.CUI_MOD_SUPER);
    frames(5);
    const copy_t = clipboard(a);
    key(c.CUI_KEY_U, c.CUI_MOD_SUPER);
    frames(5);
    const copy_u = clipboard(a);
    const totp_copy_shown = onScreen("detail.copy.totp");
    c.bwp_clipboard_set("", 0, false, 0);

    // ---- R4-04: a hidden card's number is not in its list line
    const card = cipherNamed("r5m card") orelse return fail("no item r5m card");
    const card_sub = a.dupe(u8, card.plain_sub) catch "";

    // ---- a read-only item: favorite and folder only
    if (selectNamed("r5m ro") == null) return fail("no item r5m ro");
    const ro_edit_shown = onScreen("detail.edit");
    key(c.CUI_KEY_E, c.CUI_MOD_SUPER);
    frames(10);
    const ro_editor = app.editor != null;
    var ro_name_locked = false;
    var ro_saved_fav = false;
    var ro_name_after: []const u8 = "";
    var ro_back = false;
    if (ro_editor) {
        replace("editor.name", "r5m hacked");
        ro_name_locked = std.mem.eql(u8, editorName(), "r5m ro");
        if (onScreen("editor.favorite")) click("editor.favorite");
        click("editor.save");
        _ = waitIdle(60);
        frames(5);
        if (cipherNamed("r5m ro")) |cph| ro_saved_fav = cph.favorite and app.editor == null;
        if (app.editor != null) ro_name_after = a.dupe(u8, editorError()) catch "";
        if (app.editor != null) app.closeEditor();
        // and back
        if (selectNamed("r5m ro") != null) {
            key(c.CUI_KEY_E, c.CUI_MOD_SUPER);
            frames(10);
            if (app.editor != null) {
                click("editor.favorite");
                click("editor.save");
                _ = waitIdle(60);
                frames(5);
                if (cipherNamed("r5m ro")) |cph| ro_back = !cph.favorite;
            }
        }
    }

    var out: std.Io.Writer.Allocating = .init(a);
    std.json.Stringify.value(.{
        .copy_p = copy_p,
        .copy_t = copy_t,
        .copy_u = copy_u,
        .totp_copy_shown = totp_copy_shown,
        .card_sub = card_sub,
        .ro_edit_shown = ro_edit_shown,
        .ro_editor = ro_editor,
        .ro_name_locked = ro_name_locked,
        .ro_saved_fav = ro_saved_fav,
        .ro_save_err = ro_name_after,
        .ro_back = ro_back,
    }, .{ .whitespace = .indent_2 }, &out.writer) catch return fail("json");
    const path = std.fmt.allocPrint(a, "{s}/r5m.json", .{out_dir}) catch return;
    std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = out.written() }) catch return fail("write r5m.json");
    c.bwp_clipboard_set("", 0, false, 0);
    c.bwp_clipboard_use(null);
}
