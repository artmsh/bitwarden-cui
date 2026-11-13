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

/// The Secure Enclave key asks for Touch ID. Only the test harness turns
/// this off (no finger at the sensor); the key is otherwise the same.
pub var touchid_biometry: bool = true;

fn seEnroll(blob: []u8, pub_key: *[65]u8) error{EnclaveFailed}!usize {
    var n: usize = 0;
    if (c.bwt_enroll(@intFromBool(touchid_biometry), blob.ptr, blob.len, &n, pub_key) != 0) return error.EnclaveFailed;
    return n;
}

fn seAgree(blob: []const u8, peer: *const [65]u8, reason: [*:0]const u8, out: *[32]u8) core.touchid.AgreeError!void {
    return switch (c.bwt_agree(blob.ptr, blob.len, peer, reason, out)) {
        c.BWT_OK => {},
        c.BWT_CANCELED => error.TouchIdCanceled,
        c.BWT_LOCKOUT => error.TouchIdLockout,
        c.BWT_INVALID => error.TouchIdInvalid,
        else => error.TouchIdFailed,
    };
}

const enclave: core.touchid.Enclave = .{ .enroll = seEnroll, .agree = seAgree };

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
    relogin: dialogs.Relogin = .{},
    confirm: dialogs.Confirm = .{},

    want_sync: bool = false,
    /// work asked for while the worker was busy (a background sync, mostly):
    /// it starts as soon as the worker is free
    queued: ?Job = null,
    /// after the next sync, open this item in the editor again ("Discard
    /// and reload" after an edit conflict)
    reopen: vault_view.Id = .{},
    last_sync_ms: i64 = 0,
    /// background sync: boot-clock time the last sync was started (by
    /// anything), the job running was started in the background (its
    /// failure goes to the status line only), the last failure's reason
    /// (empty after a good sync), and syncs completed (for the harness)
    sync_started_ms: i64 = 0,
    sync_quiet: bool = false,
    sync_error: [200]u8 = @splat(0),
    syncs: u32 = 0,
    /// Touch ID: this Mac can do it, it is turned on for the account, and
    /// the lock screen asked for it by itself once (at launch)
    touchid_available: bool = false,
    touchid_enrolled: bool = false,
    touchid_auto_done: bool = false,
    /// auto-lock: boot-clock time of the last activity in the window, and
    /// CUI's input counter as last seen
    last_active_ms: i64 = 0,
    /// benchmark builds: submit the lock screen once (see main.benchUnlock)
    bench_submit: bool = false,
    input_serial: c_ulong = 0,
    cjk_loaded: bool = false,
    /// frames left that drop CUI's cached text (after a lock or logout)
    forget_text: u8 = 0,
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
        if (c.bwt_available(@intFromBool(touchid_biometry)) == 1) {
            self.worker.enclave = enclave;
            self.touchid_available = true;
        }
        self.touchid_enrolled = self.touchid_available and core.touchid.enrolled(&self.session);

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
        if (self.forget_text > 0) {
            c.cui_text_forget(ui);
            self.forget_text -= 1;
        }

        self.handleSystemEvents();
        self.handleResult();
        self.startQueuedWork();

        switch (self.screen) {
            .login => auth.loginScreen(self, ui),
            .two_factor => auth.twoFactorScreen(self, ui),
            .locked => {
                auth.lockScreen(self, ui);
                dialogs.confirm(self, ui);
            },
            .vault => {
                // the vault may be replaced by the worker between frames;
                // hold the guard while this frame reads it
                self.guard.lockUncancelable(self.io);
                defer self.guard.unlock(self.io);
                if (self.session.vault) |*v| {
                    vault_view.screen(self, ui, v);
                    if (self.editor) |e| editor_mod.dialog(self, ui, v, e);
                    dialogs.reprompt(self, ui, v);
                    dialogs.relogin(self, ui);
                    dialogs.confirm(self, ui);
                    dialogs.folders(self, ui, v);
                } else {
                    vault_view.emptyScreen(self, ui);
                }
                self.autoLock(ui);
            },
        }
        dialogs.generator(self, ui);
        dialogs.settings(self, ui);

        const modal = self.editor != null or self.reprompt.open or self.relogin.open or self.confirm.open or self.folders_ui.open or
            self.gen.open or self.settings_ui.open;
        if (modal and !self.modal_open) x.dismissToast(ui);
        self.modal_open = modal;

        // quit and window close wait while the item window has unsaved changes
        c.bwp_set_unsaved(if (self.editor) |e| e.dirty() else false);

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
        loadScriptFonts(ui);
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
        return !self.worker.idle() or self.queued != null;
    }

    pub fn busyWith(self: *App, k: worker_mod.Kind) bool {
        if (self.queued) |q| if (q.kind == k) return true;
        return self.worker.busyWith() == k;
    }

    /// A change asked for now is taken (started, or queued behind the job
    /// in flight): what buttons that start one check, so a background sync
    /// does not grey them out.
    pub fn canSubmit(self: *App) bool {
        return self.queued == null;
    }

    /// Start a job, or queue it behind the one in flight; false (and the
    /// job is freed) when one is queued already.
    pub fn submit(self: *App, job: Job) bool {
        if (self.queued == null and !self.worker.idle()) {
            self.queued = job;
            return true;
        }
        if (self.queued != null) {
            var j = job;
            j.deinit();
            return false;
        }
        return self.worker.submit(job);
    }

    fn dropQueued(self: *App) void {
        if (self.queued) |*q| q.deinit();
        self.queued = null;
    }

    fn startQueuedWork(self: *App) void {
        if (self.queued != null and self.worker.idle()) {
            const j = self.queued.?;
            self.queued = null;
            _ = self.worker.submit(j);
            return;
        }
        if (self.screen == .vault and self.want_sync and self.worker.idle()) {
            self.want_sync = false;
            _ = self.startSync(false);
        }
    }

    pub fn syncNow(self: *App) void {
        if (!self.startSync(false)) self.want_sync = true;
    }

    fn startSync(self: *App, quiet: bool) bool {
        if (!self.submit(Job.init(.sync))) return false;
        self.sync_started_ms = self.nowMs();
        self.sync_quiet = quiet;
        return true;
    }

    /// No sync closer together than this, however often the window gains focus.
    pub const sync_gap_ms: i64 = 5 * 60_000;
    /// While the window keeps focus, a sync this often.
    pub const sync_every_ms: i64 = 15 * 60_000;

    /// Sync in the background when the user comes back to the window, and
    /// now and then while it has focus; never while locked, under a dialog
    /// that waits for the master password, or while other work runs.
    fn backgroundSync(self: *App, focused: bool) void {
        if (self.screen != .vault) return;
        // a frame at least once a minute to notice that a sync is due
        c.cui_request_wakeup(self.ui, 60);
        if (self.relogin.open or self.reprompt.open or self.busy()) return;
        const since = self.nowMs() - self.sync_started_ms;
        const due = (focused and since >= sync_gap_ms) or (c.bwp_window_key() and since >= sync_every_ms);
        if (due) _ = self.startSync(true);
    }

    fn handleResult(self: *App) void {
        var r = self.worker.take() orelse return;
        // the server ended the session (revoked, password changed elsewhere):
        // log in again over the vault; an open edit waits for it
        if (r.session_expired and self.screen == .vault and r.kind != .relogin) {
            self.relogin.ask();
            if (self.editor) |e| e.setError("Your session has expired. Log in again, then save.");
            return;
        }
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
            .unlock, .touchid_unlock => {
                if (r.touchid_dropped) self.touchid_enrolled = false;
                // Touch ID did not open it: typing goes to the password
                // field again (the button had the focus)
                if (r.kind == .touchid_unlock and !r.ok) self.lock.epoch +%= 1;
                if (r.canceled) {
                    // the user chose the password: nothing to say
                } else if (r.ok) {
                    if (self.lock.discarded_draft) x.toast(self.ui, "Unsaved changes were discarded", "The vault locked while an item had unsaved changes.", c.CUI_TONE_WARNING);
                    self.lock.discarded_draft = false;
                    self.lock.clear();
                    self.markActive();
                    self.screen = .vault;
                    self.vault.reset();
                    self.want_sync = true;
                } else if (r.wrong_password) {
                    // the offline copy opens with the password it was saved under
                    self.lock.setError("Invalid master password. If you changed it on another device, the previous one still opens this offline copy; Log out and log in to use the new one.");
                } else {
                    self.lock.setError(r.message());
                }
            },
            .verify => self.reprompt.result(self, r.ok, r.message()),
            .relogin => {
                if (r.ok) {
                    self.relogin.close();
                    self.last_sync_ms = core.session.unixMs();
                    if (self.editor) |e| e.err[0] = 0;
                    x.toast(self.ui, "Logged in again", null, c.CUI_TONE_SUCCESS);
                } else if (r.challenge) |ch| {
                    var chv = ch;
                    chv.deinit(self.gpa);
                    self.relogin.setError("This account uses two-step login: choose Log out, then log in again.");
                } else self.relogin.setError(if (r.message().len > 0) r.message() else "Could not log in again.");
            },
            .sync => {
                if (r.ok) {
                    self.last_sync_ms = core.session.unixMs();
                    self.syncs +%= 1;
                    self.sync_error[0] = 0;
                    self.reopenEditor();
                } else {
                    const m = r.message();
                    const reason = if (m.len > 0) m else "The sync failed.";
                    const n = @min(reason.len, self.sync_error.len - 1);
                    @memcpy(self.sync_error[0..n], reason[0..n]);
                    self.sync_error[n] = 0;
                    if (!self.sync_quiet) x.toast(self.ui, "Sync failed", self.z(r.message()), c.CUI_TONE_DANGER);
                }
            },
            .create => {
                if (r.ok) {
                    self.closeEditor();
                    self.vault.select(r.new_id[0..r.new_id_len]);
                    x.toast(self.ui, "Item added", null, c.CUI_TONE_SUCCESS);
                    self.synced();
                } else if (self.editor) |e| e.setError(r.message());
            },
            .update => {
                if (r.ok) {
                    self.closeEditor();
                    x.toast(self.ui, "Item saved", null, c.CUI_TONE_SUCCESS);
                    self.synced();
                } else if (self.editor) |e| {
                    e.setError(r.message());
                    e.conflict = r.conflict;
                }
            },
            .delete, .restore => {
                if (r.ok) {
                    self.synced();
                    x.toast(self.ui, switch (r.kind) {
                        .restore => "Item restored",
                        else => "Item deleted",
                    }, null, c.CUI_TONE_SUCCESS);
                } else x.toast(self.ui, "The change failed", self.z(r.message()), c.CUI_TONE_DANGER);
            },
            .folder_create, .folder_rename, .folder_delete => {
                if (r.ok) self.synced();
                if (r.ok) x.toast(self.ui, "Folders updated", null, c.CUI_TONE_SUCCESS) else x.toast(self.ui, "The folder change failed", self.z(r.message()), c.CUI_TONE_DANGER);
            },
            .logout => {},
            .touchid_enroll => {
                self.touchid_enrolled = r.ok;
                if (r.ok) {
                    x.toast(self.ui, "Touch ID unlock is on", null, c.CUI_TONE_SUCCESS);
                } else if (!r.canceled) x.toast(self.ui, "Touch ID unlock is off", self.z(r.message()), c.CUI_TONE_DANGER);
            },
            .touchid_forget => {
                self.touchid_enrolled = false;
                x.toast(self.ui, "Touch ID unlock is off", null, c.CUI_TONE_SUCCESS);
            },
        }
    }

    /// A change went through: the session synced after it.
    fn synced(self: *App) void {
        self.last_sync_ms = core.session.unixMs();
        self.sync_error[0] = 0;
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
        self.sync_started_ms = self.nowMs();
        self.sync_error[0] = 0;
        self.touchid_enrolled = self.touchid_available and core.touchid.enrolled(&self.session);
    }

    // ---------------- lock / logout ----------------

    /// Drop every secret the UI holds and show the lock screen now; the
    /// worker wipes the keys and the vault as soon as its job returns.
    pub fn lockNow(self: *App) void {
        if (self.screen != .vault) return;
        const draft = if (self.editor) |e| e.dirty() else false;
        self.wipeUiSecrets();
        self.lock.discarded_draft = draft;
        self.reopen = .{};
        self.worker.requestLock();
        self.screen = .locked;
        self.lock.epoch +%= 1;
        // the UI thread decrypted for display (TOTP, revealed fields)
        secure.scrubStack(256 * 1024);
        self.want_sync = false;
    }

    pub fn logout(self: *App, message: ?[]const u8) void {
        self.wipeUiSecrets();
        self.sync_error[0] = 0;
        self.touchid_enrolled = false; // the worker deletes it with the account
        self.tf.end(self);
        self.worker.requestLogout();
        self.screen = .login;
        self.want_sync = false;
        self.reopen = .{};
        @memset(&self.email, 0);
        if (message) |m| self.login.setError(m);
    }

    /// Leave a session the server ended for the login screen. Unlike
    /// logout, the account and its offline copy stay on disk: until the
    /// next login, the vault still unlocks offline.
    pub fn expiredToLogin(self: *App) void {
        self.wipeUiSecrets();
        self.worker.requestLock();
        self.screen = .login;
        self.want_sync = false;
        self.reopen = .{};
        self.login.initFrom(&self.settings);
        self.login.setError("Your session has expired. Log in again.");
    }

    fn wipeUiSecrets(self: *App) void {
        self.dropQueued();
        self.closeEditor();
        self.relogin.close();
        self.gen.wipe();
        self.reprompt.close();
        self.confirm.close();
        self.vault.reset();
        self.lock.clear();
        secure.zero(self.frame_mem); // also what CUI may still point at: the
        // next frame rebuilds every string from scratch
        self.frame_fba.reset();
        c.bwp_clipboard_lock();
        // CUI's shaped right-to-left lines keep copies of their text: now,
        // and after the frames that may still paint the old screen
        c.cui_text_forget(self.ui);
        self.forget_text = 2;
    }

    /// Drop the editor's changes, sync, and open the item again as the
    /// server has it now.
    pub fn reloadEditor(self: *App, id: []const u8) void {
        self.reopen.set(id);
        self.closeEditor();
        self.syncNow();
    }

    fn reopenEditor(self: *App) void {
        if (self.reopen.len == 0) return;
        defer self.reopen = .{};
        self.guard.lockUncancelable(self.io);
        defer self.guard.unlock(self.io);
        const v = if (self.session.vault) |*v| v else return;
        for (v.ciphers) |*cph| if (cph.id.len > 0 and self.reopen.eql(cph.id)) {
            if (cph.deleted) {
                // moved to the trash elsewhere: show it there, not in a view that leaves it out
                self.vault.setFilter(.trash, "");
                self.vault.select(cph.id);
                x.toast(self.ui, "This item is in the trash", "It was deleted on another device. Restore it to edit it.", c.CUI_TONE_WARNING);
                return;
            }
            self.vault.select(cph.id);
            editor_mod.openEdit(self, v, cph);
            return;
        };
        // purged elsewhere: nothing to show
        self.vault.select("");
    }

    /// The length of the text on the pasteboard (0 when none).
    pub fn clipboardLen(self: *App) usize {
        _ = self;
        const p = c.bwp_clipboard_get();
        if (p == null) return 0;
        return std.mem.len(p);
    }

    pub fn closeEditor(self: *App) void {
        if (self.editor) |e| {
            e.destroy(self.gpa);
            self.editor = null;
        }
    }

    fn handleSystemEvents(self: *App) void {
        const ev = c.bwp_take_events();
        if (ev & c.BWP_EV_CLOSE_BLOCKED != 0) if (self.editor) |e| {
            e.setError("You have unsaved changes. Save them, or press Esc twice to discard them, before closing.");
        };
        const sleepish: u32 = c.BWP_EV_SLEEP | c.BWP_EV_SCREEN_LOCKED | c.BWP_EV_SESSION_RESIGNED;
        if (ev & sleepish != 0 and self.settings.lock_on_sleep) self.lockNow();
        self.backgroundSync(ev & c.BWP_EV_FOCUSED != 0);
    }

    pub fn nowMsPub(self: *App) i64 {
        return self.nowMs();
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

    /// Glyphs the embedded fonts (Latin only) lack, from system fonts, mapped
    /// rather than read: pages load as glyphs are drawn. Static fonts only:
    /// the SF fonts are variable, and their default instance is Ultralight.
    fn loadScriptFonts(ui: x.Ui) void {
        const S = struct {
            fn load(u: x.Ui, path: [*:0]const u8) c.cui_font {
                const f = c.bwp_map_font(path);
                if (f.data == null) return -1;
                return c.cui_font_load_memory(u, f.data, f.size, false);
            }
            fn fallback(u: x.Ui, role: c.cui_font, id: c.cui_font) void {
                if (id >= 0) c.cui_font_add_fallback(u, role, id);
            }
        };
        // Latin Extended, Greek, Cyrillic, Hebrew, Arabic: first for each role
        const arial = S.load(ui, "/System/Library/Fonts/Supplemental/Arial.ttf");
        const menlo = S.load(ui, "/System/Library/Fonts/Menlo.ttc");
        S.fallback(ui, c.CUI_FONT_BODY, arial);
        // (Arial Bold is heavier than the embedded medium weight; regular is closer)
        S.fallback(ui, c.CUI_FONT_MEDIUM, arial);
        S.fallback(ui, c.CUI_FONT_DISPLAY, arial);
        S.fallback(ui, c.CUI_FONT_MONO, menlo);
        S.fallback(ui, c.CUI_FONT_MONO, arial);
        // other scripts: found by the search through every loaded font, in this order
        _ = S.load(ui, "/System/Library/Fonts/Supplemental/Mshtakan.ttc"); // Armenian
        _ = S.load(ui, "/System/Library/Fonts/Supplemental/Tahoma.ttf"); // Thai
        _ = S.load(ui, "/System/Library/Fonts/Kohinoor.ttc"); // Devanagari
        _ = S.load(ui, "/System/Library/Fonts/Supplemental/Arial Unicode.ttf"); // the rest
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
