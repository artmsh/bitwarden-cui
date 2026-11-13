//! Add / edit item dialog.
//!
//! The editor holds the item's decrypted values in fixed buffers inside one
//! heap block from the wiping allocator: closing the editor (save, cancel,
//! lock) wipes all of it at once.
const std = @import("std");
const core = @import("core");
const x = @import("cuix.zig");
const c = x.c;
const App = @import("app.zig").App;
const Job = @import("../worker.zig").Job;
const vv = @import("vault_view.zig");

const secure = core.secure;
const vault = core.vault;
const edit = core.edit;
const Vault = vault.Vault;
const Cipher = vault.Cipher;
const FieldKind = vault.FieldKind;
const CipherType = vault.CipherType;

const nkinds = @typeInfo(FieldKind).@"enum".field_names.len;
const max_collections = 64;

const match_labels = [_][*:0]const u8{ "Default match", "Base domain", "Host", "Starts with", "Exact", "Regular expression", "Never" };
pub const brands = [_][*:0]const u8{ "-- Select --", "Visa", "Mastercard", "American Express", "Discover", "Diners Club", "JCB", "Maestro", "UnionPay", "RuPay", "Other" };
/// what Bitwarden stores for each of `brands` (its clients' CardComponent values)
const brand_values = [brands.len][]const u8{ "", "Visa", "Mastercard", "Amex", "Discover", "Diners Club", "JCB", "Maestro", "UnionPay", "RuPay", "Other" };

/// The `brands` entry of a stored value; an unknown one is "Other". The
/// label is accepted too (earlier versions stored "American Express").
fn brandIndex(value: []const u8) c_int {
    if (value.len == 0) return 0;
    for (brand_values[1..], brands[1..], 1..) |v, label, i|
        if (std.ascii.eqlIgnoreCase(v, value) or std.ascii.eqlIgnoreCase(std.mem.span(label), value)) return @intCast(i);
    return brands.len - 1;
}

/// A stored brand as people read it ("Amex" -> "American Express").
pub fn brandLabel(value: []const u8) []const u8 {
    const i = brandIndex(value);
    return if (i == 0 or i == brands.len - 1) value else std.mem.span(brands[@intCast(i)]);
}
const months = [_][*:0]const u8{ "-- Month --", "01 - January", "02 - February", "03 - March", "04 - April", "05 - May", "06 - June", "07 - July", "08 - August", "09 - September", "10 - October", "11 - November", "12 - December" };
const titles = [_][*:0]const u8{ "-- Select --", "Mr", "Mrs", "Ms", "Mx", "Dr" };

/// Room to type beyond what a field was opened with.
const slack = 1024;

/// A text field's buffer (NUL-terminated inside), sized to hold whatever the
/// item has: nothing an item holds is cut to fit the editor. It grows before
/// a frame whose typing or paste would not fit (`Editor.makeRoom`).
const Text = struct {
    buf: []u8 = &.{},

    fn init(gpa: std.mem.Allocator, min: usize, s: []const u8) !Text {
        const b = try gpa.alloc(u8, @max(min, s.len + 1 + slack));
        @memset(b, 0);
        @memcpy(b[0..s.len], s);
        return .{ .buf = b };
    }

    pub fn get(self: *const Text) []const u8 {
        return std.mem.sliceTo(self.buf, 0);
    }

    fn set(self: *Text, s: []const u8) void {
        core.store.copyZ(self.buf, s);
    }

    /// At least `n` bytes free after the text; the old buffer is wiped.
    fn reserve(self: *Text, gpa: std.mem.Allocator, n: usize) !void {
        const len = self.get().len;
        if (self.buf.len >= len + 1 + n) return;
        const b = try gpa.alloc(u8, @max(self.buf.len * 2, len + 1 + n + slack));
        @memset(b, 0);
        @memcpy(b[0..len], self.buf[0..len]);
        secure.zero(self.buf);
        gpa.free(self.buf);
        self.buf = b;
    }

    fn deinit(self: *Text, gpa: std.mem.Allocator) void {
        secure.zero(self.buf);
        gpa.free(self.buf);
        self.buf = &.{};
    }
};

const UriBuf = struct { text: Text, match: c_int = 0 };
pub const CustomBuf = struct {
    name: Text,
    value: Text,
    kind: vault.CustomFieldType = .text,
    linked: ?u32 = null,
    on: bool = false,
};

pub const Editor = struct {
    gpa: std.mem.Allocator,
    open: bool = true,
    kind: CipherType,
    id: [64]u8 = @splat(0),
    id_len: usize = 0,
    /// the item's revision when the editor opened (an update based on it is
    /// refused if another client saved the item since)
    revision: [64]u8 = @splat(0),
    revision_len: usize = 0,
    name: Text = .{},
    notes: Text = .{},
    values: [nkinds]Text = @splat(.{}),
    uris: std.ArrayList(UriBuf) = .empty,
    custom: std.ArrayList(CustomBuf) = .empty,
    folder: [64]u8 = @splat(0),
    folder_len: usize = 0,
    favorite: bool = false,
    reprompt: bool = false,
    owner: c_int = 0,
    collections: [max_collections]bool = @splat(false),
    brand: c_int = 0,
    month: c_int = 0,
    title: c_int = 0,
    err: [256:0]u8 = @splat(0),
    /// digest of the contents as opened: unsaved changes = a different one
    baseline: [32]u8 = @splat(0),
    /// Escape pressed with unsaved changes: the next Escape discards them,
    /// unless the form changed since (`armed_digest`)
    discard_armed: bool = false,
    armed_digest: [32]u8 = @splat(0),
    /// this opening of the editor: its widgets start with fresh state (focus,
    /// undo) instead of what the previous editor's left
    serial: u32 = 0,
    /// the last save was refused because the item changed elsewhere
    conflict: bool = false,
    /// the organization hides this item's passwords (viewPassword false):
    /// its secret values are not decrypted here, and a save keeps them
    hidden: bool = false,
    /// ... and it has hidden custom fields: the fields are kept as they are
    custom_locked: bool = false,
    /// the organization gives read-only access: only the member's own
    /// folder and Favorite change (the server's partial update)
    read_only: bool = false,

    fn alloc(gpa: std.mem.Allocator, kind: CipherType) !*Editor {
        const e = try gpa.create(Editor);
        e.* = .{ .gpa = gpa, .kind = kind };
        errdefer e.destroy(gpa);
        e.name = try .init(gpa, 512, "");
        e.notes = try .init(gpa, 10001, "");
        for (&e.values) |*t| t.* = try .init(gpa, 1024, "");
        return e;
    }

    pub fn destroy(self: *Editor, gpa: std.mem.Allocator) void {
        self.name.deinit(gpa);
        self.notes.deinit(gpa);
        for (&self.values) |*t| t.deinit(gpa);
        for (self.uris.items) |*u| u.text.deinit(gpa);
        self.uris.deinit(gpa);
        for (self.custom.items) |*f| {
            f.name.deinit(gpa);
            f.value.deinit(gpa);
        }
        self.custom.deinit(gpa);
        secure.zero(std.mem.asBytes(self));
        gpa.destroy(self); // the wiping allocator clears it again
    }

    pub fn setError(self: *Editor, m: []const u8) void {
        core.store.copyZ(&self.err, if (m.len == 0) "Saving failed." else m);
    }

    fn isNew(self: *const Editor) bool {
        return self.id_len == 0;
    }

    pub fn value(self: *Editor, k: FieldKind) *Text {
        return &self.values[@intFromEnum(k)];
    }

    pub fn setPassword(self: *Editor, s: []const u8) void {
        self.value(.password).set(s);
    }

    fn addUri(self: *Editor, s: []const u8, match: c_int) !void {
        var t = try Text.init(self.gpa, 1024, s);
        errdefer t.deinit(self.gpa);
        try self.uris.append(self.gpa, .{ .text = t, .match = match });
    }

    fn addCustom(self: *Editor, name: []const u8, val: []const u8, kind: vault.CustomFieldType, linked: ?u32) !void {
        var n = try Text.init(self.gpa, 256, name);
        errdefer n.deinit(self.gpa);
        var v = try Text.init(self.gpa, 2048, val);
        errdefer v.deinit(self.gpa);
        try self.custom.append(self.gpa, .{ .name = n, .value = v, .kind = kind, .linked = linked, .on = std.mem.eql(u8, val, "true") });
    }

    /// What the form holds now.
    fn digest(self: *const Editor) [32]u8 {
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        const S = struct {
            fn put(hh: *std.crypto.hash.sha2.Sha256, b: []const u8) void {
                var n: [8]u8 = undefined;
                std.mem.writeInt(u64, &n, b.len, .little);
                hh.update(&n);
                hh.update(b);
            }
        };
        S.put(&h, self.name.get());
        S.put(&h, self.notes.get());
        for (&self.values) |*t| S.put(&h, t.get());
        for (self.uris.items) |*u| {
            S.put(&h, u.text.get());
            S.put(&h, std.mem.asBytes(&u.match));
        }
        for (self.custom.items) |*f| {
            S.put(&h, f.name.get());
            S.put(&h, f.value.get());
            S.put(&h, &.{ @intFromEnum(f.kind), @intFromBool(f.on) });
        }
        S.put(&h, self.folder[0..self.folder_len]);
        S.put(&h, &.{ @intFromBool(self.favorite), @intFromBool(self.reprompt) });
        S.put(&h, std.mem.asBytes(&self.owner));
        S.put(&h, std.mem.asBytes(&self.collections));
        var out: [32]u8 = undefined;
        h.final(&out);
        return out;
    }

    /// The form differs from what it was opened with.
    pub fn dirty(self: *const Editor) bool {
        const d = self.digest();
        return !std.mem.eql(u8, &d, &self.baseline);
    }

    fn markClean(self: *Editor) void {
        self.baseline = self.digest();
    }

    /// Every text buffer has at least `n` bytes free (before a frame that
    /// may type or paste that much into whichever field has the keyboard).
    fn makeRoom(self: *Editor, n: usize) !void {
        try self.name.reserve(self.gpa, n);
        try self.notes.reserve(self.gpa, n);
        for (&self.values) |*t| try t.reserve(self.gpa, n);
        for (self.uris.items) |*u| try u.text.reserve(self.gpa, n);
        for (self.custom.items) |*f| {
            try f.name.reserve(self.gpa, n);
            try f.value.reserve(self.gpa, n);
        }
    }

    /// Esc, a click outside or the close button: an unchanged form closes;
    /// with changes, the first asks and a second one, with nothing changed
    /// in between, discards them.
    fn dismiss(self: *Editor) bool {
        if (!self.dirty()) return true;
        const d = self.digest();
        if (self.discard_armed and std.mem.eql(u8, &d, &self.armed_digest)) return true;
        self.discard_armed = true;
        self.armed_digest = d;
        self.setError("You have unsaved changes. Press Esc again to discard them, or Save.");
        return false;
    }
};

var next_serial: u32 = 0;

fn create(app: *App, kind: CipherType) ?*Editor {
    app.closeEditor();
    const e = Editor.alloc(app.gpa, kind) catch return null;
    next_serial +%= 1;
    e.serial = next_serial;
    app.editor = e;
    return e;
}

pub fn openNew(app: *App, v: *Vault, kind: CipherType) void {
    const e = create(app, kind) orelse return;
    const st = &app.vault;
    switch (st.filter) {
        .folder => {
            const id = st.filter_id.get();
            @memcpy(e.folder[0..id.len], id);
            e.folder_len = id.len;
        },
        .favorites => e.favorite = true,
        .collection => {
            const cid = st.filter_id.get();
            for (v.collections, 0..) |col, i| if (std.mem.eql(u8, col.id, cid)) {
                for (v.orgs, 0..) |org, oi| if (std.mem.eql(u8, org.id, col.org_id)) {
                    e.owner = @intCast(oi + 1);
                };
                if (i < max_collections) e.collections[i] = true;
            };
        },
        else => {},
    }
    if (kind == .login) e.addUri("", 0) catch {};
    e.markClean();
}

pub fn openEdit(app: *App, v: *Vault, cph: *const Cipher) void {
    if (cph.deleted) return;
    // a text field holds no NUL character (CUI's buffers end at the first):
    // such a value would be saved back cut short, and an untouched field
    // with it
    if (!cph.decrypt_error and hasNul(app, v, cph)) {
        x.toast(app.ui, "This item cannot be edited here", "One of its values contains a NUL character, which the editor cannot hold; saving would cut it short. Edit it with `bwcui edit`.", c.CUI_TONE_DANGER);
        return;
    }
    // a value that does not decrypt would be saved back empty: not here
    if (cph.decrypt_error or !fill(app, v, cph)) {
        app.closeEditor();
        x.toast(app.ui, "This item cannot be edited here", "Some of its values could not be decrypted; saving would lose them.", c.CUI_TONE_DANGER);
    }
}

/// Any value the editor would load contains a NUL character.
fn hasNul(app: *App, v: *Vault, cph: *const Cipher) bool {
    const gpa = app.gpa;
    const S = struct {
        fn check(vv_: *Vault, g: std.mem.Allocator, cp: *const Cipher, enc: ?[]const u8) bool {
            const e = enc orelse return false;
            const s = vv_.decryptValue(g, cp, e) catch return false;
            defer secure.free(g, s);
            return std.mem.indexOfScalar(u8, s, 0) != null;
        }
    };
    if (std.mem.indexOfScalar(u8, cph.plain_name, 0) != null) return true;
    if (S.check(v, gpa, cph, cph.notes)) return true;
    for (cph.fields) |f| {
        if (!cph.view_password and f.kind.info().secret) continue;
        if (S.check(v, gpa, cph, f.value)) return true;
    }
    for (cph.uris) |u| if (std.mem.indexOfScalar(u8, u.plain, 0) != null) return true;
    for (cph.custom) |f| {
        if (S.check(v, gpa, cph, f.name)) return true;
        if (!(!cph.view_password and f.type == .hidden) and S.check(v, gpa, cph, f.value)) return true;
    }
    return false;
}

fn fill(app: *App, v: *Vault, cph: *const Cipher) bool {
    const e = create(app, cph.kind) orelse return false;
    const gpa = app.gpa;
    @memcpy(e.id[0..cph.id.len], cph.id);
    e.id_len = cph.id.len;
    const rl = @min(cph.revision_date.len, e.revision.len);
    @memcpy(e.revision[0..rl], cph.revision_date[0..rl]);
    e.revision_len = rl;
    const D = struct {
        fn dec(vv_: *Vault, g: std.mem.Allocator, cp: *const Cipher, enc: []const u8) ?[]u8 {
            return vv_.decryptValue(g, cp, enc) catch null;
        }
    };
    e.name.deinit(gpa);
    e.name = Text.init(gpa, 512, cph.plain_name) catch return false;
    if (cph.notes) |n| {
        const s = D.dec(v, gpa, cph, n) orelse return false;
        defer secure.free(gpa, s);
        e.notes.deinit(gpa);
        e.notes = Text.init(gpa, 10001, s) catch return false;
    }
    e.hidden = !cph.view_password;
    e.read_only = !cph.edit;
    for (cph.custom) |f| e.custom_locked = e.custom_locked or (e.hidden and f.type == .hidden);
    for (cph.fields) |f| {
        if (e.hidden and f.kind.info().secret) continue;
        const s = D.dec(v, gpa, cph, f.value) orelse return false;
        defer secure.free(gpa, s);
        e.value(f.kind).deinit(gpa);
        e.value(f.kind).* = Text.init(gpa, 1024, s) catch return false;
    }
    for (cph.uris) |u| {
        e.addUri(u.plain, if (u.match) |m| @as(c_int, m) + 1 else 0) catch return false;
    }
    if (!e.custom_locked) for (cph.custom) |f| {
        const name = if (f.name) |n| (D.dec(v, gpa, cph, n) orelse return false) else null;
        defer if (name) |s| secure.free(gpa, s);
        const val = if (f.value) |n| (D.dec(v, gpa, cph, n) orelse return false) else null;
        defer if (val) |s| secure.free(gpa, s);
        e.addCustom(name orelse "", val orelse "", f.type, f.linked_id) catch return false;
    };
    if (cph.folder_id) |f| {
        @memcpy(e.folder[0..f.len], f);
        e.folder_len = f.len;
    }
    e.favorite = cph.favorite;
    e.reprompt = cph.reprompt;
    e.brand = brandIndex(e.value(.brand).get());
    e.month = monthIndex(e.value(.exp_month).get());
    e.title = indexOf(&titles, e.value(.title).get(), false);
    e.markClean();
    return true;
}

fn indexOf(list: []const [*:0]const u8, s: []const u8, last_is_other: bool) c_int {
    if (s.len == 0) return 0;
    for (list[1..], 1..) |item, i| if (std.ascii.eqlIgnoreCase(std.mem.span(item), s)) return @intCast(i);
    return if (last_is_other) @intCast(list.len - 1) else 0;
}

fn monthIndex(s: []const u8) c_int {
    const n = std.fmt.parseInt(u8, std.mem.trim(u8, s, " "), 10) catch return 0;
    return if (n >= 1 and n <= 12) n else 0;
}

// ===================================================================== dialog

pub fn dialog(app: *App, ui: x.Ui, v: *Vault, e: *Editor) void {
    const title = if (e.isNew()) app.zf("New {s}", .{lower(app, e.kind.label())}) else "Edit item";
    const saving = app.busyWith(.create) or app.busyWith(.update);
    // Esc reaches the editor only when nothing opened over it (a select,
    // a menu, the generator) took it: CUI reports it as a dismissal
    var dismissed = false;
    if (!x.dialog(ui, title, &e.open, x.o(c.cui_dialog_opts, .{ .width = 580, .persistent = true, .dismissed = &dismissed }))) {
        if (!e.open) app.closeEditor();
        return;
    }
    defer c.cui_dialog_end(ui);
    if (dismissed and !saving and e.dismiss()) {
        app.closeEditor();
        return;
    }
    // what this frame may type or paste fits whichever field takes it
    const paste = if (c.cui_shortcut(ui, c.CUI_MOD_PRIMARY, c.CUI_KEY_V)) app.clipboardLen() else 0;
    e.makeRoom(@max(slack / 2, paste + 1)) catch {
        e.setError("Out of memory: the last change may not fit.");
    };
    c.cui_push_id_int(ui, @bitCast(e.serial));
    defer c.cui_pop_id(ui);

    // the alert under the form takes room the footer needs on a short window
    const alert_h: f32 = if (e.err[0] != 0) 100 else 0;
    c.cui_scroll_begin(ui, &x.o(c.cui_scroll_opts, .{ .id = "editor", .height = x.px(@max(160, c.cui_viewport_size(ui).y - 230 - alert_h)), .gap = 12, .pad = 2 }));
    if (e.read_only) x.alert(ui, "Read-only", "Your organization lets you view this item. You can change its folder and Favorite, which are yours.", c.CUI_TONE_INFO);
    c.cui_push_disabled(ui, e.read_only);
    _ = x.input(ui, "name", e.name.buf, x.o(c.cui_input_opts, .{ .label = "Name", .autofocus = e.isNew() }));
    x.mark(ui, "editor.name");

    switch (e.kind) {
        .login => loginFields(app, ui, e),
        .card => cardFields(app, ui, e),
        .identity => identityFields(app, ui, e),
        .ssh_key => sshFields(app, ui, v, e),
        else => {},
    }
    c.cui_pop_disabled(ui);

    // organize
    x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 10 }));
    folderSelect(app, ui, v, e);
    if (e.isNew() and v.orgs.len > 0) ownerSelect(app, ui, v, e);
    x.end(ui);
    if (e.isNew() and e.owner > 0) collectionChecks(app, ui, v, e);
    x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 18 }));
    _ = x.hit(ui, "editor.favorite", x.switch_(ui, "Favorite", &e.favorite, null));
    c.cui_push_disabled(ui, e.read_only);
    _ = x.switch_(ui, "Master password re-prompt", &e.reprompt, null);
    x.end(ui);

    _ = x.textarea(ui, "notes", e.notes.buf, x.o(c.cui_input_opts, .{ .label = "Notes", .height = 90 }));
    x.mark(ui, "editor.notes");
    customFields(app, ui, e);
    c.cui_pop_disabled(ui);
    c.cui_scroll_end(ui);

    if (e.err[0] != 0) x.alert(ui, if (e.discard_armed) "Unsaved changes" else "Could not save", &e.err, if (e.discard_armed) c.CUI_TONE_WARNING else c.CUI_TONE_DANGER);
    c.cui_dialog_footer_begin(ui);
    if (e.conflict and !saving) {
        if (x.hit(ui, "editor.reload", x.button(ui, "Discard and reload", x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_GHOST, .icon = c.CUI_ICON_REFRESH_CW })))) {
            app.reloadEditor(e.id[0..e.id_len]);
            c.cui_dialog_footer_end(ui);
            return;
        }
    }
    if (x.button(ui, "Cancel", x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_GHOST, .disabled = saving }))) {
        app.closeEditor();
        c.cui_dialog_footer_end(ui);
        return;
    }
    if (x.hit(ui, "editor.save", x.button(ui, "Save", x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_PRIMARY, .loading = saving, .shortcut = "⌘S" }))) or
        (c.cui_shortcut(ui, c.CUI_MOD_PRIMARY, c.CUI_KEY_S) and !saving)) save(app, v, e);
    c.cui_dialog_footer_end(ui);
}

fn lower(app: *App, s: []const u8) []const u8 {
    const m = app.fa().alloc(u8, s.len) catch return s;
    return std.ascii.lowerString(m, s);
}

fn field(app: *App, ui: x.Ui, e: *Editor, k: FieldKind, secret: bool) void {
    c.cui_push_id_int(ui, @intFromEnum(k));
    const hide = e.hidden and k.info().secret;
    _ = x.input(ui, "v", e.value(k).buf, x.o(c.cui_input_opts, .{ .label = app.z(k.info().label), .password = secret, .disabled = hide, .placeholder = if (hide) @as([*c]const u8, hidden_text) else null }));
    x.markf(ui, "editor.{t}", .{k});
    c.cui_pop_id(ui);
}

fn loginFields(app: *App, ui: x.Ui, e: *Editor) void {
    field(app, ui, e, .username, false);
    x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 6, .@"align" = c.CUI_ALIGN_END }));
    x.column(ui, x.o(c.cui_box, .{ .width = x.fill }));
    field(app, ui, e, .password, true);
    x.end(ui);
    if (!e.hidden and x.hit(ui, "editor.generate", x.iconButton(ui, c.CUI_ICON_SPARKLES, "Generate password", .{ .size = c.CUI_SIZE_MD }))) app.gen.openForEditor();
    x.end(ui);
    const pw = e.value(.password).get();
    if (pw.len > 0 and !e.hidden) _ = c.cui_password_strength(ui, e.value(.password).buf.ptr);
    c.cui_push_id_int(ui, @intFromEnum(FieldKind.totp));
    _ = x.input(ui, "v", e.value(.totp).buf, x.o(c.cui_input_opts, .{ .label = "Authenticator key (TOTP)", .password = true, .disabled = e.hidden, .placeholder = if (e.hidden) hidden_text else "otpauth://… or the base32 key" }));
    x.mark(ui, "editor.totp");
    c.cui_pop_id(ui);

    x.caption(ui, "Websites");
    var remove: ?usize = null;
    for (e.uris.items, 0..) |*u, i| {
        c.cui_push_id_int(ui, @intCast(i));
        x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 6 }));
        _ = x.input(ui, "uri", u.text.buf, x.o(c.cui_input_opts, .{ .placeholder = "https://example.com", .width = x.fill }));
        x.markf(ui, "editor.uri{d}", .{i});
        _ = x.select(ui, "match", &match_labels, &u.match, x.o(c.cui_select_opts, .{ .width = x.px(150) }));
        if (x.iconButton(ui, c.CUI_ICON_X, "Remove", .{})) remove = i;
        x.end(ui);
        c.cui_pop_id(ui);
    }
    if (remove) |r| {
        var u = e.uris.orderedRemove(r);
        u.text.deinit(e.gpa);
    }
    if (x.hit(ui, "editor.add_uri", x.button(ui, "Add website", x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_LINK, .icon = c.CUI_ICON_PLUS, .size = c.CUI_SIZE_SM })))) e.addUri("", 0) catch {};
}

fn cardFields(app: *App, ui: x.Ui, e: *Editor) void {
    field(app, ui, e, .cardholder_name, false);
    x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 10 }));
    if (x.select(ui, "brand", &brands, &e.brand, x.o(c.cui_select_opts, .{ .label = "Brand", .width = x.fill })))
        e.value(.brand).set(brand_values[@intCast(e.brand)]);
    x.mark(ui, "editor.brand");
    x.column(ui, x.o(c.cui_box, .{ .width = x.fill }));
    field(app, ui, e, .number, true);
    x.end(ui);
    x.end(ui);
    x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 10 }));
    if (x.select(ui, "month", &months, &e.month, x.o(c.cui_select_opts, .{ .label = "Expiration month", .width = x.fill }))) {
        var b: [3]u8 = undefined;
        e.value(.exp_month).set(if (e.month == 0) "" else std.fmt.bufPrint(&b, "{d}", .{e.month}) catch "");
    }
    x.column(ui, x.o(c.cui_box, .{ .width = x.fill }));
    field(app, ui, e, .exp_year, false);
    x.end(ui);
    x.column(ui, x.o(c.cui_box, .{ .width = x.fill }));
    field(app, ui, e, .code, true);
    x.end(ui);
    x.end(ui);
}

fn identityFields(app: *App, ui: x.Ui, e: *Editor) void {
    if (x.select(ui, "title", &titles, &e.title, x.o(c.cui_select_opts, .{ .label = "Title", .width = x.px(160) })))
        e.value(.title).set(if (e.title == 0) "" else std.mem.span(titles[@intCast(e.title)]));
    const rows = [_][]const FieldKind{
        &.{ .first_name, .middle_name, .last_name },
        &.{ .id_username, .company },
        &.{ .ssn, .passport_number, .license_number },
        &.{ .email, .phone },
        &.{.address1},
        &.{.address2},
        &.{.address3},
        &.{ .city, .state },
        &.{ .postal_code, .country },
    };
    for (rows) |r| {
        x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 10 }));
        for (r) |k| {
            x.column(ui, x.o(c.cui_box, .{ .width = x.fill }));
            field(app, ui, e, k, k.info().secret);
            x.end(ui);
        }
        x.end(ui);
    }
}

fn sshFields(app: *App, ui: x.Ui, v: *Vault, e: *Editor) void {
    _ = v;
    x.alert(ui, "The key itself cannot be changed here", "Name, folder, notes and fields are saved; the key pair stays as it is.", c.CUI_TONE_INFO);
    for ([_]FieldKind{ .ssh_public_key, .ssh_fingerprint }) |k| {
        x.caption(ui, app.z(k.info().label));
        x.text(ui, app.z(e.value(k).get()), x.o(c.cui_text_opts, .{ .font = c.CUI_FONT_MONO, .size = 11.5, .width = x.fill }));
    }
}

fn folderSelect(app: *App, ui: x.Ui, v: *Vault, e: *Editor) void {
    const items = app.fa().alloc([*:0]const u8, v.folders.len + 1) catch return;
    items[0] = "No folder";
    var idx: c_int = 0;
    for (v.folders, 0..) |f, i| {
        items[i + 1] = app.z(f.name);
        if (e.folder_len > 0 and std.mem.eql(u8, f.id, e.folder[0..e.folder_len])) idx = @intCast(i + 1);
    }
    x.column(ui, x.o(c.cui_box, .{ .width = x.fill }));
    if (x.hit(ui, "editor.folder", x.select(ui, "folder", items, &idx, x.o(c.cui_select_opts, .{ .label = "Folder", .width = x.fill })))) {
        if (idx == 0) e.folder_len = 0 else {
            const id = v.folders[@intCast(idx - 1)].id;
            @memcpy(e.folder[0..id.len], id);
            e.folder_len = id.len;
        }
    }
    x.end(ui);
}

fn ownerSelect(app: *App, ui: x.Ui, v: *Vault, e: *Editor) void {
    const items = app.fa().alloc([*:0]const u8, v.orgs.len + 1) catch return;
    items[0] = "Me";
    for (v.orgs, 0..) |org, i| items[i + 1] = app.z(org.name);
    x.column(ui, x.o(c.cui_box, .{ .width = x.fill }));
    if (x.select(ui, "owner", items, &e.owner, x.o(c.cui_select_opts, .{ .label = "Owner", .width = x.fill }))) e.collections = @splat(false);
    x.end(ui);
}

fn collectionChecks(app: *App, ui: x.Ui, v: *Vault, e: *Editor) void {
    const org = v.orgs[@intCast(e.owner - 1)];
    x.caption(ui, "Collections");
    var any = false;
    for (v.collections, 0..) |col, i| {
        if (i >= max_collections or !std.mem.eql(u8, col.org_id, org.id)) continue;
        any = true;
        c.cui_push_id_int(ui, @intCast(i));
        _ = x.checkbox(ui, app.z(col.name), &e.collections[i]);
        c.cui_pop_id(ui);
    }
    if (!any) x.text(ui, "This organization has no collections you can add to.", x.o(c.cui_text_opts, .{ .color = x.muted, .size = 12 }));
}

const hidden_text = "Hidden by your organization; kept as it is";

fn customFields(app: *App, ui: x.Ui, e: *Editor) void {
    x.caption(ui, "Custom fields");
    if (e.custom_locked) {
        x.text(ui, "Your organization hides some of these values: the custom fields are kept as they are.", x.o(c.cui_text_opts, .{ .color = x.muted, .size = 12, .width = x.fill }));
        return;
    }
    var remove: ?usize = null;
    for (e.custom.items, 0..) |*f, i| {
        c.cui_push_id_int(ui, @intCast(i));
        x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 6 }));
        _ = x.input(ui, "name", f.name.buf, x.o(c.cui_input_opts, .{ .placeholder = "Field name", .width = x.px(170) }));
        x.markf(ui, "editor.custom{d}.name", .{i});
        switch (f.kind) {
            .boolean => {
                x.row(ui, x.o(c.cui_box, .{ .width = x.fill }));
                if (x.checkbox(ui, "", &f.on)) f.value.set(if (f.on) "true" else "false");
                x.end(ui);
            },
            .linked => {
                x.text(ui, app.zf("Linked ({d})", .{f.linked orelse 0}), x.o(c.cui_text_opts, .{ .color = x.muted, .width = x.fill }));
            },
            else => {
                _ = x.input(ui, "value", f.value.buf, x.o(c.cui_input_opts, .{ .placeholder = "Value", .width = x.fill, .password = f.kind == .hidden }));
                x.markf(ui, "editor.custom{d}.value", .{i});
            },
        }
        if (x.iconButton(ui, c.CUI_ICON_X, "Remove field", .{})) remove = i;
        x.end(ui);
        c.cui_pop_id(ui);
    }
    if (remove) |r| {
        var f = e.custom.orderedRemove(r);
        f.name.deinit(e.gpa);
        f.value.deinit(e.gpa);
    }
    if (x.hit(ui, "editor.add_field", c.cui_menu_begin(ui, "Add field", &x.o(c.cui_menu_opts, .{ .icon = c.CUI_ICON_PLUS, .variant = c.CUI_BUTTON_LINK })))) {
        inline for (.{ .{ "Text", vault.CustomFieldType.text }, .{ "Hidden", vault.CustomFieldType.hidden }, .{ "Checkbox", vault.CustomFieldType.boolean } }) |t| {
            const chosen = c.cui_menu_item_ex(ui, t[0], &x.o(c.cui_menu_item_opts, .{}));
            x.markLabel(ui, "editor.add_field." ++ t[0], t[0]);
            if (chosen) e.addCustom("", if (t[1] == .boolean) "false" else "", t[1], null) catch {};
        }
        c.cui_menu_end(ui);
    }
}

// ===================================================================== save

fn save(app: *App, v: *Vault, e: *Editor) void {
    const name = std.mem.trim(u8, e.name.get(), " \t\r\n");
    if (name.len == 0 and !e.read_only) return e.setError("The name is required.");
    if (e.isNew() and e.owner > 0) {
        var any = false;
        for (e.collections) |b| any = any or b;
        if (!any) return e.setError("Choose at least one collection for an organization item.");
    }
    e.err[0] = 0;
    e.discard_armed = false;
    e.conflict = false;
    var j = Job.init(if (e.isNew()) .create else .update);
    const a = j.arena.allocator();
    if (e.read_only) {
        // the member's own part only: the server takes nothing else
        var d: edit.Draft = .{ .kind = e.kind, .kind_given = false };
        d.folder_set = true;
        d.folder_id = if (e.folder_len > 0) j.dupe(e.folder[0..e.folder_len]) else null;
        d.favorite = e.favorite;
        j.draft = d;
        j.id = j.dupe(e.id[0..e.id_len]);
        if (!app.submit(j)) e.setError("Another change is still being saved. Try again in a moment.");
        return;
    }
    // every value the form shows is set (an update keeps nothing else of the
    // form's); the SSH key pair is not editable here and stays as it is
    var d: edit.Draft = .{ .kind = e.kind, .name = j.dupe(name) };
    d.notes = j.dupe(e.notes.get());
    d.folder_set = true;
    d.folder_id = if (e.folder_len > 0) j.dupe(e.folder[0..e.folder_len]) else null;
    d.favorite = e.favorite;
    d.reprompt = e.reprompt;
    if (e.kind != .ssh_key) for (FieldKind.forType(e.kind)) |k| {
        if (e.hidden and k.info().secret) continue; // kept as it is
        const s = e.value(k).get();
        d.set(k, j.dupe(if (k == .totp or k == .number) std.mem.trim(u8, s, " ") else s));
    };
    if (e.kind == .login) {
        const uris = a.alloc(edit.UriDraft, e.uris.items.len) catch return;
        var n: usize = 0;
        for (e.uris.items) |*u| {
            const s = std.mem.trim(u8, u.text.get(), " \t");
            if (s.len == 0) continue;
            uris[n] = .{ .uri = j.dupe(s), .match = if (u.match == 0) null else @intCast(u.match - 1) };
            n += 1;
        }
        d.uris = uris[0..n];
    }
    const custom = a.alloc(edit.CustomDraft, e.custom.items.len) catch return;
    for (e.custom.items, 0..) |*f, i| {
        custom[i] = .{
            .name = j.dupe(f.name.get()),
            .value = if (f.kind == .linked) "" else j.dupe(f.value.get()),
            .type = f.kind,
            .linked_id = f.linked,
        };
    }
    d.custom = if (e.custom_locked) null else custom;
    if (!e.isNew() and e.revision_len > 0) d.expected_revision = j.dupe(e.revision[0..e.revision_len]);
    j.draft = d;
    if (e.isNew()) {
        if (e.owner > 0) {
            const org = v.orgs[@intCast(e.owner - 1)];
            j.organization_id = j.dupe(org.id);
            var ids = std.ArrayList([]const u8).initCapacity(a, v.collections.len) catch return;
            for (v.collections, 0..) |col, i| if (i < max_collections and e.collections[i] and std.mem.eql(u8, col.org_id, org.id)) {
                ids.appendAssumeCapacity(j.dupe(col.id));
            };
            j.collection_ids = ids.items;
        }
    } else {
        j.id = j.dupe(e.id[0..e.id_len]);
    }
    if (!app.submit(j)) e.setError("Another change is still being saved. Try again in a moment.");
    _ = vv;
}
