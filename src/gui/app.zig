//! Application state and the per-frame entry point.
//!
//! Memory rules for secrets on the UI side:
//! - text typed into password fields lives in App-owned buffers that are
//!   wiped as soon as they were handed to the worker (or on lock/quit);
//! - decrypted values exist only for the frame that shows them: `z()` and
//!   `fa()` allocate from `frame_mem`, which is wiped at the start of the next
//!   frame (CUI lays out and draws after the frame callback returns, so the
//!   memory must outlive the callback) and immediately on lock;
//! - nothing keeps pointers into the vault across frames: the selection is
//!   an id, re-resolved every frame.
const std = @import("std");
const core = @import("core");
const x = @import("cuix.zig");
const c = x.c;
const worker_mod = @import("../worker.zig");
const auth = @import("auth.zig");
const vault_view = @import("vault_view.zig");
const editor_mod = @import("editor.zig");
const dialogs = @import("dialogs.zig");

const secure = core.secure;
const Session = core.session.Session;
const Worker = worker_mod.Worker;
const Job = worker_mod.Job;

pub const Screen = enum { login, two_factor, locked, vault };

pub const frame_mem_size = 512 * 1024;

pub const App = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    store: core.store.Store,
    session: Session,
    settings: core.store.Settings,
    guard: std.Io.Mutex = .init,
    worker: Worker,

    ui: x.Ui = undefined,
    platform_ready: bool = false,
    screen: Screen = .login,

    frame_mem: []u8,
    frame_fba: std.heap.FixedBufferAllocator,

    /// the account shown on the lock screen and in the sidebar
    email: [256:0]u8 = @splat(0),
    server: [256:0]u8 = @splat(0),

    login: auth.Login = .{},
    tf: auth.TwoFactor = .{},
    lock: auth.Lock = .{},
    vault: vault_view.State = .{},
    editor: ?*editor_mod.Editor = null,
    gen: dialogs.Generator = .{},
    settings_ui: dialogs.SettingsUi = .{},
    folders_ui: dialogs.Folders = .{},
    reprompt: dialogs.Reprompt = .{},
    confirm: dialogs.Confirm = .{},

    want_sync: bool = false,
    last_sync_ms: i64 = 0,
    /// auto-lock: boot-clock time of the last activity in the window, and
    /// CUI's input counter as last seen
    last_active_ms: i64 = 0,
    /// benchmark builds: submit the lock screen once (see main.benchUnlock)
    bench_submit: bool = false,
    input_serial: c_ulong = 0,
    cjk_loaded: bool = false,
    /// a dialog was open last frame (a dialog opening takes the toast down)
    modal_open: bool = false,

    pub fn create(gpa: std.mem.Allocator, io: std.Io, home_override: ?[]const u8, home: []const u8) !*App {
        const self = try gpa.create(App);
        errdefer gpa.destroy(self);
        const mem = try gpa.alloc(u8, frame_mem_size);
        errdefer gpa.free(mem);
        @memset(mem, 0);
        self.* = .{
            .gpa = gpa,
            .io = io,
            .store = try core.store.Store.open(gpa, io, home_override, home),
            .session = undefined,
            .settings = undefined,
            .worker = undefined,
            .frame_mem = mem,
            .frame_fba = .init(mem),
        };
        errdefer self.store.close();
        self.session = try Session.init(gpa, io, &self.store);
        self.session.guard = &self.guard;
        self.settings = core.store.Settings.load(&self.store);
        self.worker = .{ .io = io, .session = &self.session, .wake = c.bwp_wake };

        if (self.session.account) |a| {
            core.store.copyZ(&self.email, a.email);
            core.store.copyZ(&self.server, a.server);
            self.screen = .locked;
        } else {
            self.screen = .login;
        }
        self.login.initFrom(&self.settings);
        try self.worker.start();
        return self;
    }

    pub fn destroy(self: *App) void {
        self.wipeUiSecrets();
        self.login.clearSecrets();
        self.tf.end(self);
        self.vault.deinit(self.gpa);
        if (self.gen.wordlist) |w| self.gpa.destroy(w);
        self.worker.stop(); // locks the session on the way out
        self.session.deinit();
        self.store.close();
        secure.zero(self.frame_mem);
        self.gpa.free(self.frame_mem);
        c.bwp_shutdown();
        self.gpa.destroy(self);
    }

    // ---------------- frame memory ----------------

    pub fn fa(self: *App) std.mem.Allocator {
        return self.frame_fba.allocator();
    }

    /// NUL-terminated copy for CUI, valid for this frame (wiped next frame).
    pub fn z(self: *App, s: []const u8) [*:0]const u8 {
        const m = self.fa().allocSentinel(u8, s.len, 0) catch return "…";
        @memcpy(m, s);
        return m.ptr;
    }

    pub fn zf(self: *App, comptime fmt: []const u8, args: anytype) [*:0]const u8 {
        return (std.fmt.allocPrintSentinel(self.fa(), fmt, args, 0) catch return "…").ptr;
    }

    fn resetFrameMem(self: *App) void {
        secure.zero(self.frame_mem[0..self.frame_fba.end_index]);
        self.frame_fba.reset();
    }

    // ---------------- entry ----------------

    pub fn frame(self: *App, ui: x.Ui) void {
        self.ui = ui;
        self.resetFrameMem();
        if (!self.platform_ready) self.setupPlatform(ui);

        self.handleSystemEvents();
        self.handleResult();
        self.startQueuedWork();

        switch (self.screen) {
            .login => auth.loginScreen(self, ui),
            .two_factor => auth.twoFactorScreen(self, ui),
            .locked => auth.lockScreen(self, ui),
            .vault => {
                // the vault may be replaced by the worker between frames;
                // hold the guard while this frame reads it
                self.guard.lockUncancelable(self.io);
                defer self.guard.unlock(self.io);
                if (self.session.vault) |*v| {
                    vault_view.screen(self, ui, v);
                    if (self.editor) |e| editor_mod.dialog(self, ui, v, e);
                    dialogs.reprompt(self, ui, v);
                    dialogs.confirm(self, ui, v);
                    dialogs.folders(self, ui, v);
                } else {
                    vault_view.emptyScreen(self, ui);
                }
                self.autoLock(ui);
            },
        }
        dialogs.generator(self, ui);
        dialogs.settings(self, ui);

        const modal = self.editor != null or self.reprompt.open or self.confirm.open or self.folders_ui.open or
            self.gen.open or self.settings_ui.open;
        if (modal and !self.modal_open) x.dismissToast(ui);
        self.modal_open = modal;

        // Secure Event Input follows the focused field, every frame (a field
        // that disappears while focused sends no blur)
        c.bwp_secure_input(c.cui_password_focused(ui));
    }

    fn setupPlatform(self: *App, ui: x.Ui) void {
        self.platform_ready = true;
        const pi = x.o(c.cui_platform_iface, .{
            .user = self,
            .set_clipboard = setClipboard,
            .get_clipboard = getClipboard,
            .set_cursor = setCursor,
            .draw_emoji = drawEmoji,
        });
        c.cui_set_platform(ui, &pi);
        c.bwp_init(c.cui_app_native_window(null));
        self.applyTheme();
    }

    pub fn applyTheme(self: *App) void {
        switch (self.settings.theme) {
            .light => c.cui_set_theme(self.ui, c.CUI_THEME_LIGHT),
            .dark => c.cui_set_theme(self.ui, c.CUI_THEME_DARK),
            .system => {}, // cui_app follows the system (follow_system_theme)
        }
    }

    // CUI's own copy/paste (text fields). A copy out of a password field is
    // a secret: concealed from clipboard managers and cleared later.
    fn setClipboard(user: ?*anyopaque, utf8: [*c]const u8) callconv(.c) void {
        const self: *App = @ptrCast(@alignCast(user));
        if (utf8 == null) return;
        const s = std.mem.span(utf8);
        const secret = c.cui_password_focused(self.ui);
        c.bwp_clipboard_set(s.ptr, s.len, secret, if (secret) self.clipboardSeconds() else 0);
    }
    fn getClipboard(user: ?*anyopaque) callconv(.c) [*c]const u8 {
        _ = user;
        return c.bwp_clipboard_get();
    }
    fn setCursor(user: ?*anyopaque, cur: c.cui_cursor) callconv(.c) void {
        _ = user;
        c.bwp_set_cursor(@intCast(cur));
    }
    fn drawEmoji(user: ?*anyopaque, utf8: [*c]const u8, len: c_int, px: c_int, rgba: [*c]u8) callconv(.c) bool {
        _ = user;
        return c.bwp_draw_emoji(utf8, len, px, rgba);
    }

    pub fn clipboardSeconds(self: *App) c_int {
        return @intCast(self.settings.clipboard_seconds);
    }

    /// Copy a value out of the vault: concealed, cleared after the timeout.
    pub fn copySecret(self: *App, value: []const u8, what: []const u8) void {
        c.bwp_clipboard_set(value.ptr, value.len, true, self.clipboardSeconds());
        x.toast(self.ui, self.zf("{s} copied", .{what}), if (self.settings.clipboard_seconds > 0)
            self.zf("The clipboard is cleared in {d} seconds.", .{self.settings.clipboard_seconds})
        else
            null, c.CUI_TONE_SUCCESS);
    }

    // ---------------- worker ----------------

    pub fn busy(self: *App) bool {
        return !self.worker.idle();
    }

    pub fn busyWith(self: *App, k: worker_mod.Kind) bool {
        return self.worker.busyWith() == k;
    }

    pub fn submit(self: *App, job: Job) bool {
        return self.worker.submit(job);
    }

    fn startQueuedWork(self: *App) void {
        if (self.screen == .vault and self.want_sync and self.worker.idle()) {
            self.want_sync = false;
            _ = self.submit(Job.init(.sync));
        }
    }

    pub fn syncNow(self: *App) void {
        if (!self.submit(Job.init(.sync))) self.want_sync = true;
    }

    fn handleResult(self: *App) void {
        var r = self.worker.take() orelse return;
        switch (r.kind) {
            .login => {
                if (r.ok) {
                    self.afterLogin();
                } else if (r.challenge) |ch| {
                    self.tf.begin(self, ch);
                    self.screen = .two_factor;
                } else {
                    self.login.setError(r.message());
                    if (self.screen == .two_factor) self.tf.setError(r.message());
                }
            },
            .send_email => {
                if (r.ok) x.toast(self.ui, "Verification code sent", self.tf.emailHint(), c.CUI_TONE_SUCCESS) else self.tf.setError(r.message());
            },
            .unlock => {
                if (r.ok) {
                    self.lock.clear();
                    self.markActive();
                    self.screen = .vault;
                    self.vault.reset();
                    self.want_sync = true;
                } else {
                    self.lock.setError(r.message());
                }
            },
            .verify => self.reprompt.result(self, r.ok, r.message()),
            .sync => {
                if (r.ok) {
                    self.last_sync_ms = core.session.unixMs();
                } else if (r.session_expired) {
                    self.logout("Your session has expired. Log in again.");
                } else {
                    x.toast(self.ui, "Sync failed", self.z(r.message()), c.CUI_TONE_DANGER);
                }
            },
            .create => {
                if (r.ok) {
                    self.closeEditor();
                    self.vault.select(r.new_id[0..r.new_id_len]);
                    x.toast(self.ui, "Item added", null, c.CUI_TONE_SUCCESS);
                    self.last_sync_ms = core.session.unixMs();
                } else if (self.editor) |e| e.setError(r.message());
            },
            .update => {
                if (r.ok) {
                    self.closeEditor();
                    x.toast(self.ui, "Item saved", null, c.CUI_TONE_SUCCESS);
                    self.last_sync_ms = core.session.unixMs();
                } else if (self.editor) |e| e.setError(r.message());
            },
            .delete, .restore => {
                if (r.ok) {
                    x.toast(self.ui, switch (r.kind) {
                        .restore => "Item restored",
                        else => "Item deleted",
                    }, null, c.CUI_TONE_SUCCESS);
                } else x.toast(self.ui, "The change failed", self.z(r.message()), c.CUI_TONE_DANGER);
            },
            .folder_create, .folder_rename, .folder_delete => {
                if (r.ok) x.toast(self.ui, "Folders updated", null, c.CUI_TONE_SUCCESS) else x.toast(self.ui, "The folder change failed", self.z(r.message()), c.CUI_TONE_DANGER);
            },
            .logout => {},
        }
    }

    fn afterLogin(self: *App) void {
        // the worker is idle until the next submit: reading its session is safe
        if (self.session.account) |a| {
            core.store.copyZ(&self.email, a.email);
            core.store.copyZ(&self.server, a.server);
        }
        core.store.copyZ(&self.settings.last_server, std.mem.sliceTo(&self.login.server, 0));
        core.store.copyZ(&self.settings.last_email, std.mem.sliceTo(&self.email, 0));
        self.settings.save(&self.store) catch {};
        self.login.clearSecrets();
        self.tf.end(self);
        self.markActive();
        self.screen = .vault;
        self.vault.reset();
        self.last_sync_ms = core.session.unixMs();
    }

    // ---------------- lock / logout ----------------

    /// Drop every secret the UI holds and show the lock screen now; the
    /// worker wipes the keys and the vault as soon as its job returns.
    pub fn lockNow(self: *App) void {
        if (self.screen != .vault) return;
        self.wipeUiSecrets();
        self.worker.requestLock();
        self.screen = .locked;
        // the UI thread decrypted for display (TOTP, revealed fields)
        secure.scrubStack(256 * 1024);
        self.want_sync = false;
    }

    pub fn logout(self: *App, message: ?[]const u8) void {
        self.wipeUiSecrets();
        self.tf.end(self);
        self.worker.requestLogout();
        self.screen = .login;
        self.want_sync = false;
        @memset(&self.email, 0);
        if (message) |m| self.login.setError(m);
    }

    fn wipeUiSecrets(self: *App) void {
        self.closeEditor();
        self.gen.wipe();
        self.reprompt.close();
        self.confirm.close();
        self.vault.reset();
        self.lock.clear();
        secure.zero(self.frame_mem); // also what CUI may still point at: the
        // next frame rebuilds every string from scratch
        self.frame_fba.reset();
        c.bwp_clipboard_forget();
    }

    pub fn closeEditor(self: *App) void {
        if (self.editor) |e| {
            e.destroy(self.gpa);
            self.editor = null;
        }
    }

    fn handleSystemEvents(self: *App) void {
        const ev = c.bwp_take_events();
        if (ev != 0 and self.settings.lock_on_sleep) self.lockNow();
    }

    /// A clock that keeps counting while the Mac sleeps.
    fn nowMs(self: *App) i64 {
        return std.Io.Clock.boot.now(self.io).toMilliseconds();
    }

    /// The vault was just opened, or the user did something in the window.
    fn markActive(self: *App) void {
        self.last_active_ms = self.nowMs();
    }

    /// Bitwarden's vault timeout: minutes since the last key press, click or
    /// scroll in this window (or the unlock), whatever else the Mac is doing.
    fn autoLock(self: *App, ui: x.Ui) void {
        const serial = c.cui_input_serial(ui);
        if (serial != self.input_serial) {
            self.input_serial = serial;
            self.markActive();
        }
        if (self.settings.lock_minutes == 0) return;
        const limit_ms: i64 = @as(i64, self.settings.lock_minutes) * 60_000;
        const quiet = self.nowMs() - self.last_active_ms;
        if (quiet >= limit_ms) {
            self.lockNow();
            return;
        }
        c.cui_request_wakeup(ui, @floatFromInt(@divFloor(limit_ms - quiet, 1000) + 1));
    }

    /// Glyphs the embedded fonts lack: CJK from a system font, mapped (not
    /// read), and only once an item needs it.
    pub fn needCjk(self: *App) void {
        if (self.cjk_loaded) return;
        self.cjk_loaded = true;
        const f = c.bwp_map_font("/System/Library/Fonts/Hiragino Sans GB.ttc");
        if (f.data == null) return;
        const id = c.cui_font_load_memory(self.ui, f.data, f.size, false);
        if (id < 0) return;
        inline for (.{ c.CUI_FONT_BODY, c.CUI_FONT_MEDIUM, c.CUI_FONT_DISPLAY, c.CUI_FONT_MONO }) |role|
            c.cui_font_add_fallback(self.ui, role, id);
    }
};
