//! Password generator, settings, folders, master password re-prompt and
//! confirmation dialogs.
const std = @import("std");
const core = @import("core");
const x = @import("cuix.zig");
const c = x.c;
const App = @import("app.zig").App;
const Job = @import("../worker.zig").Job;
const vv = @import("vault_view.zig");

const secure = core.secure;
const gen = core.generator;
const Vault = core.vault.Vault;

// ===================================================================== generator

pub const Generator = struct {
    open: bool = false,
    for_editor: bool = false,
    mode: c_int = 0,
    length: f32 = 20,
    upper: bool = true,
    lower: bool = true,
    numbers: bool = true,
    special: bool = true,
    min_numbers: f64 = 1,
    min_special: f64 = 1,
    avoid_ambiguous: bool = false,
    words: f64 = 6,
    separator: [4:0]u8 = .{ '-', 0, 0, 0 },
    capitalize: bool = false,
    include_number: bool = false,
    out: [512]u8 = @splat(0),
    out_len: usize = 0,
    dirty: bool = true,
    wordlist: ?*gen.Words = null,

    pub fn openStandalone(self: *Generator) void {
        self.open = true;
        self.for_editor = false;
        self.dirty = true;
    }

    pub fn openForEditor(self: *Generator) void {
        self.open = true;
        self.for_editor = true;
        self.dirty = true;
    }

    pub fn wipe(self: *Generator) void {
        secure.zero(&self.out);
        self.out_len = 0;
        self.open = false;
        self.dirty = true;
    }

    fn regenerate(self: *Generator, app: *App) void {
        self.dirty = false;
        secure.zero(&self.out);
        if (self.mode == 0) {
            const p = gen.password(.{
                .length = @intFromFloat(@round(self.length)),
                .uppercase = self.upper,
                .lowercase = self.lower,
                .numbers = self.numbers,
                .special = self.special,
                .min_numbers = @intFromFloat(self.min_numbers),
                .min_special = @intFromFloat(self.min_special),
                .avoid_ambiguous = self.avoid_ambiguous,
            }, &self.out);
            self.out_len = p.len;
        } else {
            if (self.wordlist == null) {
                const w = app.gpa.create(gen.Words) catch return;
                w.* = gen.Words.init();
                self.wordlist = w;
            }
            const p = gen.passphrase(self.wordlist.?, .{
                .words = @intFromFloat(self.words),
                .separator = self.separator[0],
                .capitalize = self.capitalize,
                .include_number = self.include_number,
            }, &self.out);
            self.out_len = p.len;
        }
    }
};

pub fn generator(app: *App, ui: x.Ui) void {
    const g = &app.gen;
    if (!g.open) return;
    if (g.for_editor and app.editor == null) g.for_editor = false;
    if (!x.dialog(ui, "Password generator", &g.open, x.o(c.cui_dialog_opts, .{ .width = 480 }))) {
        if (!g.open) g.wipe();
        return;
    }
    defer c.cui_dialog_end(ui);
    if (g.dirty) g.regenerate(app);

    const modes = [_][*:0]const u8{ "Password", "Passphrase" };
    if (x.segmented(ui, "mode", &modes, &g.mode)) g.dirty = true;

    // the result
    _ = c.cui_card_begin(ui, &x.o(c.cui_card_opts, .{ .width = x.fill, .pad = 14, .muted = true, .dir = c.CUI_ROW, .@"align" = c.CUI_ALIGN_CENTER, .gap = 6 }));
    x.text(ui, app.z(g.out[0..g.out_len]), x.o(c.cui_text_opts, .{ .font = c.CUI_FONT_MONO, .size = 15, .width = x.fill }));
    if (x.iconButton(ui, c.CUI_ICON_REFRESH_CW, "Regenerate", .{})) g.dirty = true;
    if (x.iconButton(ui, c.CUI_ICON_COPY, "Copy", .{})) app.copySecret(g.out[0..g.out_len], "Password");
    c.cui_card_end(ui);

    if (g.mode == 0) {
        if (c.cui_slider_ex(ui, "Length", &g.length, 5, 128, &x.o(c.cui_slider_opts, .{ .step = 1, .show_value = true, .width = x.fill }))) g.dirty = true;
        x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 16, .wrap = true }));
        if (x.checkbox(ui, "A-Z", &g.upper)) g.dirty = true;
        if (x.checkbox(ui, "a-z", &g.lower)) g.dirty = true;
        if (x.checkbox(ui, "0-9", &g.numbers)) g.dirty = true;
        if (x.checkbox(ui, "!@#$%^&*", &g.special)) g.dirty = true;
        x.end(ui);
        x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 12 }));
        if (c.cui_number_ex(ui, "minnum", &g.min_numbers, 0, 9, &x.o(c.cui_number_opts, .{ .label = "Minimum numbers", .step = 1, .width = x.fill }))) g.dirty = true;
        if (c.cui_number_ex(ui, "minspec", &g.min_special, 0, 9, &x.o(c.cui_number_opts, .{ .label = "Minimum special", .step = 1, .width = x.fill }))) g.dirty = true;
        x.end(ui);
        if (x.checkbox(ui, "Avoid ambiguous characters", &g.avoid_ambiguous)) g.dirty = true;
    } else {
        x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 12 }));
        if (c.cui_number_ex(ui, "words", &g.words, 3, 20, &x.o(c.cui_number_opts, .{ .label = "Number of words", .step = 1, .width = x.fill }))) g.dirty = true;
        x.column(ui, x.o(c.cui_box, .{ .width = x.px(120) }));
        if (x.input(ui, "sep", &g.separator, x.o(c.cui_input_opts, .{ .label = "Word separator" })) & c.CUI_CHANGED != 0) g.dirty = true;
        x.end(ui);
        x.end(ui);
        x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 16 }));
        if (x.checkbox(ui, "Capitalize", &g.capitalize)) g.dirty = true;
        if (x.checkbox(ui, "Include number", &g.include_number)) g.dirty = true;
        x.end(ui);
    }
    c.cui_dialog_footer_begin(ui);
    if (x.button(ui, "Close", x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_GHOST }))) g.wipe();
    if (g.for_editor and x.button(ui, "Use this password", x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_PRIMARY }))) {
        if (app.editor) |e| e.setPassword(g.out[0..g.out_len]);
        g.wipe();
    }
    c.cui_dialog_footer_end(ui);
}

// ===================================================================== settings

pub const SettingsUi = struct {
    open: bool = false,
};

const lock_values = [_]u32{ 1, 5, 15, 30, 60, 240, 0 };
const lock_labels = [_][*:0]const u8{ "1 minute", "5 minutes", "15 minutes", "30 minutes", "1 hour", "4 hours", "Never" };
const clip_values = [_]u32{ 10, 20, 30, 60, 120, 300, 0 };
const clip_labels = [_][*:0]const u8{ "10 seconds", "20 seconds", "30 seconds", "1 minute", "2 minutes", "5 minutes", "Never" };
const theme_labels = [_][*:0]const u8{ "System", "Light", "Dark" };
const renderer_labels = [_][*:0]const u8{ "Software (least memory)", "OpenGL (GPU)" };

fn indexIn(values: []const u32, v: u32) c_int {
    for (values, 0..) |x_, i| if (x_ == v) return @intCast(i);
    return 0;
}

pub fn settings(app: *App, ui: x.Ui) void {
    const st = &app.settings_ui;
    if (!st.open) return;
    if (!x.dialog(ui, "Settings", &st.open, x.o(c.cui_dialog_opts, .{ .width = 460 }))) return;
    defer c.cui_dialog_end(ui);
    var s = &app.settings;
    var changed = false;

    x.caption(ui, "Security");
    var li = indexIn(&lock_values, s.lock_minutes);
    if (x.select(ui, "lock", &lock_labels, &li, x.o(c.cui_select_opts, .{ .label = "Lock when this window has not been used for", .width = x.fill }))) {
        s.lock_minutes = lock_values[@intCast(li)];
        changed = true;
    }
    if (x.switch_(ui, "Lock when the Mac sleeps, locks its screen or switches user", &s.lock_on_sleep, null)) changed = true;
    if (app.touchid_available and app.screen == .vault) {
        var on = app.touchid_enrolled;
        const flipped = x.switch_(ui, "Unlock with Touch ID", &on, "The vault key is kept for this Mac's Secure Enclave, which gives it back only after Touch ID with the fingerprints enrolled now.");
        x.mark(ui, "settings.touchid");
        if (flipped and !app.submit(Job.init(if (on) .touchid_enroll else .touchid_forget)))
            x.toast(ui, "Touch ID unlock is unchanged", "Another change is still being saved. Try again in a moment.", c.CUI_TONE_WARNING);
    }
    var ci = indexIn(&clip_values, s.clipboard_seconds);
    if (x.select(ui, "clip", &clip_labels, &ci, x.o(c.cui_select_opts, .{ .label = "Clear copied values from the clipboard after", .width = x.fill }))) {
        s.clipboard_seconds = clip_values[@intCast(ci)];
        changed = true;
    }
    c.cui_separator(ui);
    x.caption(ui, "Appearance");
    var ti: c_int = @intFromEnum(s.theme);
    if (x.segmented(ui, "theme", &theme_labels, &ti)) {
        s.theme = @enumFromInt(@as(u8, @intCast(ti)));
        changed = true;
        app.applyTheme();
    }
    var ri: c_int = @intFromEnum(s.renderer);
    if (x.select(ui, "renderer", &renderer_labels, &ri, x.o(c.cui_select_opts, .{ .label = "Renderer (applies after a restart)", .width = x.fill }))) {
        s.renderer = @enumFromInt(@as(u8, @intCast(ri)));
        changed = true;
    }
    c.cui_separator(ui);
    x.text(ui, app.zf("BitwardenCUI 0.1.0 · {s}", .{std.mem.sliceTo(&app.server, 0)}), x.o(c.cui_text_opts, .{ .color = x.muted, .size = 11.5 }));
    if (changed) s.save(&app.store) catch {};
    c.cui_dialog_footer_begin(ui);
    if (x.button(ui, "Done", x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_PRIMARY }))) st.open = false;
    c.cui_dialog_footer_end(ui);
}

// ===================================================================== folders

pub const Folders = struct {
    open: bool = false,
    new_name: [256:0]u8 = @splat(0),
    editing: vv.Id = .{},
    edit_name: [256:0]u8 = @splat(0),
};

pub fn folders(app: *App, ui: x.Ui, v: *Vault) void {
    const f = &app.folders_ui;
    if (!f.open) return;
    if (!x.dialog(ui, "Folders", &f.open, x.o(c.cui_dialog_opts, .{ .width = 440 }))) return;
    defer c.cui_dialog_end(ui);
    const busy = app.busy();
    c.cui_scroll_begin(ui, &x.o(c.cui_scroll_opts, .{ .id = "folders", .height = x.px(@min(320, 44 * @as(f32, @floatFromInt(v.folders.len)) + 8)), .gap = 2 }));
    for (v.folders, 0..) |folder, i| {
        c.cui_push_id_int(ui, @intCast(i));
        x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 6 }));
        if (f.editing.eql(folder.id)) {
            const r = x.input(ui, "rename", &f.edit_name, x.o(c.cui_input_opts, .{ .width = x.fill, .autofocus = true }));
            if ((r & c.CUI_SUBMITTED != 0 or x.iconButton(ui, c.CUI_ICON_CHECK, "Save", .{ .disabled = busy })) and !busy) {
                const name = std.mem.trim(u8, std.mem.sliceTo(&f.edit_name, 0), " ");
                if (name.len > 0) {
                    var j = Job.init(.folder_rename);
                    j.id = j.dupe(folder.id);
                    j.name = j.dupe(name);
                    if (app.submit(j)) f.editing = .{};
                }
            }
            if (x.iconButton(ui, c.CUI_ICON_X, "Cancel", .{})) f.editing = .{};
        } else {
            c.cui_icon(ui, c.CUI_ICON_FOLDER, 15, x.secondary);
            x.text(ui, app.z(folder.name), x.o(c.cui_text_opts, .{ .width = x.fill, .nowrap = true }));
            if (x.hitf(ui, "folders.rename{d}", .{i}, x.iconButton(ui, c.CUI_ICON_PENCIL, "Rename", .{ .disabled = busy }))) {
                f.editing.set(folder.id);
                core.store.copyZ(&f.edit_name, folder.name);
            }
            if (x.iconButton(ui, c.CUI_ICON_TRASH_2, "Delete folder", .{ .disabled = busy }))
                app.confirm.ask(.folder_delete, folder.id, "Delete this folder?", "Its items move to \"No folder\"; they are not deleted.");
        }
        x.end(ui);
        c.cui_pop_id(ui);
    }
    c.cui_scroll_end(ui);
    x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 6 }));
    const r = x.input(ui, "new", &f.new_name, x.o(c.cui_input_opts, .{ .placeholder = "New folder name", .width = x.fill, .icon = c.CUI_ICON_FOLDER }));
    if ((r & c.CUI_SUBMITTED != 0 or x.button(ui, "Add", x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_SECONDARY, .disabled = busy }))) and !busy) {
        const name = std.mem.trim(u8, std.mem.sliceTo(&f.new_name, 0), " ");
        if (name.len > 0) {
            var j = Job.init(.folder_create);
            j.name = j.dupe(name);
            if (app.submit(j)) @memset(&f.new_name, 0);
        }
    }
    x.end(ui);
}

// ===================================================================== re-prompt

pub const Reprompt = struct {
    open: bool = false,
    id: vv.Id = .{},
    action: vv.Action = .none,
    password: [1024:0]u8 = @splat(0),
    err: [256:0]u8 = @splat(0),
    passed_id: vv.Id = .{},
    pending: vv.Action = .none,
    pending_id: vv.Id = .{},

    pub fn passed(self: *const Reprompt, id: []const u8) bool {
        return self.passed_id.len > 0 and self.passed_id.eql(id);
    }

    pub fn ask(self: *Reprompt, id: []const u8, a: vv.Action) void {
        self.open = true;
        self.id.set(id);
        self.action = a;
        self.err[0] = 0;
        secure.zero(&self.password);
    }

    pub fn takeFor(self: *Reprompt, id: []const u8) ?vv.Action {
        // a confirmation holds only while that item stays selected
        if (self.passed_id.len > 0 and !self.passed_id.eql(id)) self.passed_id = .{};
        if (self.pending == .none or !self.pending_id.eql(id)) return null;
        const a = self.pending;
        self.pending = .none;
        return a;
    }

    pub fn result(self: *Reprompt, app: *App, ok: bool, message: []const u8) void {
        secure.zero(&self.password);
        if (!ok) {
            core.store.copyZ(&self.err, if (message.len > 0) message else "Invalid master password.");
            return;
        }
        self.open = false;
        self.passed_id = self.id;
        self.pending = self.action;
        self.pending_id = self.id;
        c.cui_request_redraw(app.ui);
    }

    pub fn close(self: *Reprompt) void {
        secure.zero(&self.password);
        self.open = false;
        self.pending = .none;
        self.passed_id = .{};
    }
};

pub fn reprompt(app: *App, ui: x.Ui, v: *Vault) void {
    _ = v;
    const r = &app.reprompt;
    if (!r.open) return;
    if (!x.dialog(ui, "Confirm your master password", &r.open, x.o(c.cui_dialog_opts, .{ .width = 400, .description = "This item is protected: enter your master password to continue." }))) {
        if (!r.open) secure.zero(&r.password);
        return;
    }
    defer c.cui_dialog_end(ui);
    const busy = app.busyWith(.verify);
    var submit = false;
    if (x.input(ui, "pw", &r.password, x.o(c.cui_input_opts, .{ .label = "Master password", .password = true, .autofocus = true })) & c.CUI_SUBMITTED != 0) submit = true;
    if (r.err[0] != 0) x.alert(ui, "Not confirmed", &r.err, c.CUI_TONE_DANGER);
    c.cui_dialog_footer_begin(ui);
    if (x.button(ui, "Cancel", x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_GHOST }))) r.close();
    if (x.button(ui, "Confirm", x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_PRIMARY, .loading = busy }))) submit = true;
    c.cui_dialog_footer_end(ui);
    if (submit and !busy and r.password[0] != 0) {
        var j = Job.init(.verify);
        j.password = j.dupe(std.mem.sliceTo(&r.password, 0));
        if (app.submit(j)) {
            secure.zero(&r.password);
            r.err[0] = 0;
        }
    }
}

// ===================================================================== log in again

/// The server ended this device's session (another device revoked it, or
/// the master password changed there): the master password logs in again
/// as the same account, over the vault and any open edit.
pub const Relogin = struct {
    open: bool = false,
    password: [1024:0]u8 = @splat(0),
    err: [256:0]u8 = @splat(0),

    pub fn ask(self: *Relogin) void {
        self.open = true;
        self.err[0] = 0;
        secure.zero(&self.password);
    }

    pub fn setError(self: *Relogin, m: []const u8) void {
        core.store.copyZ(&self.err, m);
    }

    pub fn close(self: *Relogin) void {
        secure.zero(&self.password);
        self.open = false;
        self.err[0] = 0;
    }
};

pub fn relogin(app: *App, ui: x.Ui) void {
    const r = &app.relogin;
    if (!r.open) return;
    if (!x.dialog(ui, "Your session has expired", &r.open, x.o(c.cui_dialog_opts, .{ .width = 420, .description = "The server no longer accepts this device's session. Enter your master password to log in again; nothing open is lost." }))) {
        if (!r.open) secure.zero(&r.password);
        return;
    }
    defer c.cui_dialog_end(ui);
    const busy = app.busyWith(.relogin);
    var submit = false;
    if (x.input(ui, "pw", &r.password, x.o(c.cui_input_opts, .{ .label = "Master password", .password = true, .autofocus = true })) & c.CUI_SUBMITTED != 0) submit = true;
    x.mark(ui, "relogin.password");
    if (r.err[0] != 0) x.alert(ui, "Not logged in", &r.err, c.CUI_TONE_DANGER);
    c.cui_dialog_footer_begin(ui);
    if (x.hit(ui, "relogin.logout", x.button(ui, "Log out", x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_GHOST, .disabled = busy })))) {
        app.expiredToLogin();
        c.cui_dialog_footer_end(ui);
        return;
    }
    if (x.button(ui, "Log in", x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_PRIMARY, .loading = busy }))) submit = true;
    c.cui_dialog_footer_end(ui);
    if (submit and !busy and r.password[0] != 0) {
        var j = Job.init(.relogin);
        j.password = j.dupe(std.mem.sliceTo(&r.password, 0));
        if (app.submit(j)) {
            secure.zero(&r.password);
            r.err[0] = 0;
        }
    }
}

// ===================================================================== confirm

pub const Confirm = struct {
    pub const What = enum { delete, delete_forever, logout, folder_delete };
    open: bool = false,
    what: What = .delete,
    id: vv.Id = .{},
    title: [128:0]u8 = @splat(0),
    body: [256:0]u8 = @splat(0),

    pub fn ask(self: *Confirm, what: What, id: []const u8, title: []const u8, body: []const u8) void {
        self.open = true;
        self.what = what;
        self.id.set(id);
        core.store.copyZ(&self.title, title);
        core.store.copyZ(&self.body, body);
    }

    pub fn close(self: *Confirm) void {
        self.open = false;
    }
};

pub fn confirm(app: *App, ui: x.Ui) void {
    const k = &app.confirm;
    if (!k.open) return;
    if (!x.dialog(ui, &k.title, &k.open, x.o(c.cui_dialog_opts, .{ .width = 400, .description = &k.body }))) return;
    defer c.cui_dialog_end(ui);
    c.cui_dialog_footer_begin(ui);
    if (x.button(ui, "Cancel", x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_GHOST }))) k.open = false;
    const label: [*:0]const u8 = switch (k.what) {
        .delete => "Move to trash",
        .delete_forever => "Delete forever",
        .logout => "Log out",
        .folder_delete => "Delete folder",
    };
    if (x.hit(ui, "confirm.ok", x.button(ui, label, x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_DANGER, .disabled = !app.canSubmit() })))) {
        k.open = false;
        switch (k.what) {
            .logout => app.logout(null),
            .delete, .delete_forever => {
                var j = Job.init(.delete);
                j.id = j.dupe(k.id.get());
                j.permanent = k.what == .delete_forever;
                _ = app.submit(j);
            },
            .folder_delete => {
                var j = Job.init(.folder_delete);
                j.id = j.dupe(k.id.get());
                _ = app.submit(j);
            },
        }
    }
    c.cui_dialog_footer_end(ui);
}
