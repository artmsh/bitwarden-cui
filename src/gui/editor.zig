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
const max_uris = 16;
const max_custom = 24;
const max_collections = 64;

const match_labels = [_][*:0]const u8{ "Default match", "Base domain", "Host", "Starts with", "Exact", "Regular expression", "Never" };
const brands = [_][*:0]const u8{ "-- Select --", "Visa", "Mastercard", "American Express", "Discover", "Diners Club", "JCB", "Maestro", "UnionPay", "RuPay", "Other" };
const months = [_][*:0]const u8{ "-- Month --", "01 - January", "02 - February", "03 - March", "04 - April", "05 - May", "06 - June", "07 - July", "08 - August", "09 - September", "10 - October", "11 - November", "12 - December" };
const titles = [_][*:0]const u8{ "-- Select --", "Mr", "Mrs", "Ms", "Mx", "Dr" };

const UriBuf = struct { buf: [1024:0]u8 = @splat(0), match: c_int = 0 };
const CustomBuf = struct {
    name: [256:0]u8 = @splat(0),
    value: [2048:0]u8 = @splat(0),
    kind: vault.CustomFieldType = .text,
    linked: ?u32 = null,
    on: bool = false,
};

pub const Editor = struct {
    open: bool = true,
    kind: CipherType,
    id: [64]u8 = @splat(0),
    id_len: usize = 0,
    name: [512:0]u8 = @splat(0),
    notes: [10001:0]u8 = @splat(0),
    values: [nkinds][1024:0]u8 = @splat(@splat(0)),
    uris: [max_uris]UriBuf = @splat(.{}),
    uri_count: usize = 0,
    custom: [max_custom]CustomBuf = @splat(.{}),
    custom_count: usize = 0,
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

    pub fn destroy(self: *Editor, gpa: std.mem.Allocator) void {
        secure.zero(std.mem.asBytes(self));
        gpa.destroy(self); // the wiping allocator clears it again
    }

    pub fn setError(self: *Editor, m: []const u8) void {
        core.store.copyZ(&self.err, if (m.len == 0) "Saving failed." else m);
    }

    fn isNew(self: *const Editor) bool {
        return self.id_len == 0;
    }

    fn value(self: *Editor, k: FieldKind) *[1024:0]u8 {
        return &self.values[@intFromEnum(k)];
    }

    pub fn setPassword(self: *Editor, s: []const u8) void {
        core.store.copyZ(self.value(.password), s);
    }
};

fn create(app: *App, kind: CipherType) ?*Editor {
    app.closeEditor();
    const e = app.gpa.create(Editor) catch return null;
    e.* = .{ .kind = kind };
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
    if (kind == .login) e.uri_count = 1;
}

pub fn openEdit(app: *App, v: *Vault, cph: *const Cipher) void {
    if (!cph.edit or cph.deleted) return;
    const e = create(app, cph.kind) orelse return;
    const fa = app.fa();
    @memcpy(e.id[0..cph.id.len], cph.id);
    e.id_len = cph.id.len;
    core.store.copyZ(&e.name, cph.plain_name);
    if (cph.notes) |n| if (v.decryptValue(fa, cph, n)) |s| core.store.copyZ(&e.notes, s) else |_| {};
    for (cph.fields) |f| {
        const s = v.decryptValue(fa, cph, f.value) catch continue;
        core.store.copyZ(e.value(f.kind), s);
    }
    for (cph.uris) |u| {
        if (e.uri_count == max_uris) break;
        core.store.copyZ(&e.uris[e.uri_count].buf, u.plain);
        e.uris[e.uri_count].match = if (u.match) |m| @as(c_int, m) + 1 else 0;
        e.uri_count += 1;
    }
    for (cph.custom) |f| {
        if (e.custom_count == max_custom) break;
        var cb = &e.custom[e.custom_count];
        if (f.name) |n| if (v.decryptValue(fa, cph, n)) |s| core.store.copyZ(&cb.name, s) else |_| {};
        if (f.value) |val| if (v.decryptValue(fa, cph, val)) |s| core.store.copyZ(&cb.value, s) else |_| {};
        cb.kind = f.type;
        cb.linked = f.linked_id;
        cb.on = std.mem.eql(u8, std.mem.sliceTo(&cb.value, 0), "true");
        e.custom_count += 1;
    }
    if (cph.folder_id) |f| {
        @memcpy(e.folder[0..f.len], f);
        e.folder_len = f.len;
    }
    e.favorite = cph.favorite;
    e.reprompt = cph.reprompt;
    e.brand = indexOf(&brands, std.mem.sliceTo(e.value(.brand), 0), true);
    e.month = monthIndex(std.mem.sliceTo(e.value(.exp_month), 0));
    e.title = indexOf(&titles, std.mem.sliceTo(e.value(.title), 0), false);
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
    if (!x.dialog(ui, title, &e.open, x.o(c.cui_dialog_opts, .{ .width = 580, .persistent = true }))) {
        if (!e.open) app.closeEditor();
        return;
    }
    defer c.cui_dialog_end(ui);
    const saving = app.busyWith(.create) or app.busyWith(.update);

    c.cui_scroll_begin(ui, &x.o(c.cui_scroll_opts, .{ .id = "editor", .height = x.px(@max(240, c.cui_viewport_size(ui).y - 230)), .gap = 12, .pad = 2 }));
    _ = x.input(ui, "name", &e.name, x.o(c.cui_input_opts, .{ .label = "Name", .autofocus = e.isNew() }));
    x.mark(ui, "editor.name");

    switch (e.kind) {
        .login => loginFields(app, ui, e),
        .card => cardFields(app, ui, e),
        .identity => identityFields(app, ui, e),
        .ssh_key => sshFields(app, ui, v, e),
        else => {},
    }

    // organize
    x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 10 }));
    folderSelect(app, ui, v, e);
    if (e.isNew() and v.orgs.len > 0) ownerSelect(app, ui, v, e);
    x.end(ui);
    if (e.isNew() and e.owner > 0) collectionChecks(app, ui, v, e);
    x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 18 }));
    _ = x.hit(ui, "editor.favorite", x.switch_(ui, "Favorite", &e.favorite, null));
    _ = x.switch_(ui, "Master password re-prompt", &e.reprompt, null);
    x.end(ui);

    _ = x.textarea(ui, "notes", &e.notes, x.o(c.cui_input_opts, .{ .label = "Notes", .height = 90 }));
    x.mark(ui, "editor.notes");
    customFields(app, ui, e);
    c.cui_scroll_end(ui);

    if (e.err[0] != 0) x.alert(ui, "Could not save", &e.err, c.CUI_TONE_DANGER);
    c.cui_dialog_footer_begin(ui);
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
    _ = x.input(ui, "v", e.value(k), x.o(c.cui_input_opts, .{ .label = app.z(k.info().label), .password = secret }));
    x.markf(ui, "editor.{t}", .{k});
    c.cui_pop_id(ui);
}

fn loginFields(app: *App, ui: x.Ui, e: *Editor) void {
    field(app, ui, e, .username, false);
    x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 6, .@"align" = c.CUI_ALIGN_END }));
    x.column(ui, x.o(c.cui_box, .{ .width = x.fill }));
    field(app, ui, e, .password, true);
    x.end(ui);
    if (x.iconButton(ui, c.CUI_ICON_SPARKLES, "Generate password", .{ .size = c.CUI_SIZE_MD })) app.gen.openForEditor();
    x.end(ui);
    const pw = std.mem.sliceTo(e.value(.password), 0);
    if (pw.len > 0) _ = c.cui_password_strength(ui, e.value(.password));
    c.cui_push_id_int(ui, @intFromEnum(FieldKind.totp));
    _ = x.input(ui, "v", e.value(.totp), x.o(c.cui_input_opts, .{ .label = "Authenticator key (TOTP)", .password = true, .placeholder = "otpauth://… or the base32 key" }));
    x.mark(ui, "editor.totp");
    c.cui_pop_id(ui);

    x.caption(ui, "Websites");
    var remove: ?usize = null;
    for (e.uris[0..e.uri_count], 0..) |*u, i| {
        c.cui_push_id_int(ui, @intCast(i));
        x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 6 }));
        _ = x.input(ui, "uri", &u.buf, x.o(c.cui_input_opts, .{ .placeholder = "https://example.com", .width = x.fill }));
        x.markf(ui, "editor.uri{d}", .{i});
        _ = x.select(ui, "match", &match_labels, &u.match, x.o(c.cui_select_opts, .{ .width = x.px(150) }));
        if (x.iconButton(ui, c.CUI_ICON_X, "Remove", .{})) remove = i;
        x.end(ui);
        c.cui_pop_id(ui);
    }
    if (remove) |r| {
        var i = r;
        while (i + 1 < e.uri_count) : (i += 1) e.uris[i] = e.uris[i + 1];
        e.uri_count -= 1;
        secure.zero(std.mem.asBytes(&e.uris[e.uri_count]));
        e.uris[e.uri_count] = .{};
    }
    if (e.uri_count < max_uris and x.hit(ui, "editor.add_uri", x.button(ui, "Add website", x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_LINK, .icon = c.CUI_ICON_PLUS, .size = c.CUI_SIZE_SM })))) e.uri_count += 1;
}

fn cardFields(app: *App, ui: x.Ui, e: *Editor) void {
    field(app, ui, e, .cardholder_name, false);
    x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 10 }));
    if (x.select(ui, "brand", &brands, &e.brand, x.o(c.cui_select_opts, .{ .label = "Brand", .width = x.fill })))
        core.store.copyZ(e.value(.brand), if (e.brand == 0) "" else std.mem.span(brands[@intCast(e.brand)]));
    x.column(ui, x.o(c.cui_box, .{ .width = x.fill }));
    field(app, ui, e, .number, true);
    x.end(ui);
    x.end(ui);
    x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 10 }));
    if (x.select(ui, "month", &months, &e.month, x.o(c.cui_select_opts, .{ .label = "Expiration month", .width = x.fill }))) {
        var b: [3]u8 = undefined;
        core.store.copyZ(e.value(.exp_month), if (e.month == 0) "" else std.fmt.bufPrint(&b, "{d}", .{e.month}) catch "");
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
        core.store.copyZ(e.value(.title), if (e.title == 0) "" else std.mem.span(titles[@intCast(e.title)]));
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
        x.text(ui, app.z(std.mem.sliceTo(e.value(k), 0)), x.o(c.cui_text_opts, .{ .font = c.CUI_FONT_MONO, .size = 11.5, .width = x.fill }));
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
    if (x.select(ui, "folder", items, &idx, x.o(c.cui_select_opts, .{ .label = "Folder", .width = x.fill }))) {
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

fn customFields(app: *App, ui: x.Ui, e: *Editor) void {
    x.caption(ui, "Custom fields");
    var remove: ?usize = null;
    for (e.custom[0..e.custom_count], 0..) |*f, i| {
        c.cui_push_id_int(ui, @intCast(i));
        x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 6 }));
        _ = x.input(ui, "name", &f.name, x.o(c.cui_input_opts, .{ .placeholder = "Field name", .width = x.px(170) }));
        x.markf(ui, "editor.custom{d}.name", .{i});
        switch (f.kind) {
            .boolean => {
                x.row(ui, x.o(c.cui_box, .{ .width = x.fill }));
                if (x.checkbox(ui, "", &f.on)) core.store.copyZ(&f.value, if (f.on) "true" else "false");
                x.end(ui);
            },
            .linked => {
                x.text(ui, app.zf("Linked ({d})", .{f.linked orelse 0}), x.o(c.cui_text_opts, .{ .color = x.muted, .width = x.fill }));
            },
            else => {
                _ = x.input(ui, "value", &f.value, x.o(c.cui_input_opts, .{ .placeholder = "Value", .width = x.fill, .password = f.kind == .hidden }));
                x.markf(ui, "editor.custom{d}.value", .{i});
            },
        }
        if (x.iconButton(ui, c.CUI_ICON_X, "Remove field", .{})) remove = i;
        x.end(ui);
        c.cui_pop_id(ui);
    }
    if (remove) |r| {
        var i = r;
        while (i + 1 < e.custom_count) : (i += 1) e.custom[i] = e.custom[i + 1];
        e.custom_count -= 1;
        secure.zero(std.mem.asBytes(&e.custom[e.custom_count]));
        e.custom[e.custom_count] = .{};
    }
    if (e.custom_count < max_custom) {
        if (x.hit(ui, "editor.add_field", c.cui_menu_begin(ui, "Add field", &x.o(c.cui_menu_opts, .{ .icon = c.CUI_ICON_PLUS, .variant = c.CUI_BUTTON_LINK })))) {
            inline for (.{ .{ "Text", vault.CustomFieldType.text }, .{ "Hidden", vault.CustomFieldType.hidden }, .{ "Checkbox", vault.CustomFieldType.boolean } }) |t| {
                const chosen = c.cui_menu_item_ex(ui, t[0], &x.o(c.cui_menu_item_opts, .{}));
                x.markLabel(ui, "editor.add_field." ++ t[0], t[0]);
                if (chosen) {
                    e.custom[e.custom_count] = .{ .kind = t[1] };
                    if (t[1] == .boolean) core.store.copyZ(&e.custom[e.custom_count].value, "false");
                    e.custom_count += 1;
                }
            }
            c.cui_menu_end(ui);
        }
    }
}

// ===================================================================== save

fn save(app: *App, v: *Vault, e: *Editor) void {
    const name = std.mem.trim(u8, std.mem.sliceTo(&e.name, 0), " \t\r\n");
    if (name.len == 0) return e.setError("The name is required.");
    if (e.isNew() and e.owner > 0) {
        var any = false;
        for (e.collections) |b| any = any or b;
        if (!any) return e.setError("Choose at least one collection for an organization item.");
    }
    e.err[0] = 0;
    var j = Job.init(if (e.isNew()) .create else .update);
    const a = j.arena.allocator();
    var d: edit.Draft = .{ .kind = e.kind, .name = j.dupe(name) };
    d.notes = j.dupe(std.mem.sliceTo(&e.notes, 0));
    d.folder_id = if (e.folder_len > 0) j.dupe(e.folder[0..e.folder_len]) else null;
    d.favorite = e.favorite;
    d.reprompt = e.reprompt;
    for (FieldKind.forType(e.kind)) |k| {
        const s = std.mem.sliceTo(e.value(k), 0);
        d.set(k, j.dupe(if (k == .totp or k == .number) std.mem.trim(u8, s, " ") else s));
    }
    if (e.kind == .login) {
        const uris = a.alloc(edit.UriDraft, e.uri_count) catch return;
        var n: usize = 0;
        for (e.uris[0..e.uri_count]) |*u| {
            const s = std.mem.trim(u8, std.mem.sliceTo(&u.buf, 0), " \t");
            if (s.len == 0) continue;
            uris[n] = .{ .uri = j.dupe(s), .match = if (u.match == 0) null else @intCast(u.match - 1) };
            n += 1;
        }
        d.uris = uris[0..n];
    }
    const custom = a.alloc(edit.CustomDraft, e.custom_count) catch return;
    for (e.custom[0..e.custom_count], 0..) |*f, i| {
        custom[i] = .{
            .name = j.dupe(std.mem.sliceTo(&f.name, 0)),
            .value = if (f.kind == .linked) "" else j.dupe(std.mem.sliceTo(&f.value, 0)),
            .type = f.kind,
            .linked_id = f.linked,
        };
    }
    d.custom = custom;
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
