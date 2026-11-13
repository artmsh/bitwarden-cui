//! The unlocked vault: filters | item list | item details.
const std = @import("std");
const core = @import("core");
const x = @import("cuix.zig");
const c = x.c;
const App = @import("app.zig").App;
const Job = @import("../worker.zig").Job;
const dialogs = @import("dialogs.zig");
const editor = @import("editor.zig");

const secure = core.secure;
const vault = core.vault;
const Vault = vault.Vault;
const Cipher = vault.Cipher;
const FieldKind = vault.FieldKind;

pub const Filter = enum { all, favorites, login, card, identity, note, ssh, folder, no_folder, collection, trash };

pub const Id = struct {
    buf: [64]u8 = @splat(0),
    len: u8 = 0,
    pub fn set(self: *Id, s: []const u8) void {
        const n: u8 = @intCast(@min(s.len, self.buf.len));
        @memcpy(self.buf[0..n], s[0..n]);
        self.len = n;
    }
    pub fn get(self: *const Id) []const u8 {
        return self.buf[0..self.len];
    }
    pub fn eql(self: *const Id, s: []const u8) bool {
        return std.mem.eql(u8, self.get(), s);
    }
};

pub const State = struct {
    filter: Filter = .all,
    filter_id: Id = .{},
    search: [256:0]u8 = @splat(0),

    // the filtered, sorted view (indices into vault.ciphers)
    items: std.ArrayList(u32) = .empty,
    built_gen: u64 = std.math.maxInt(u64),
    built_filter: Filter = .all,
    built_filter_id: Id = .{},
    built_search: [256]u8 = @splat(0),
    built_search_len: usize = 0,

    counts: Counts = .{},

    selected: Id = .{},
    sel_index: ?u32 = null,
    sel_gen: u64 = std.math.maxInt(u64),
    /// revealed values of the selected item: FieldKind bits, and the
    /// password history at `history_bit`
    reveal: u64 = 0,
    /// revealed custom fields of the selected item, by index (any number)
    reveal_custom: std.ArrayList(u32) = .empty,
    show_history: bool = false,
    scroll_to_selected: bool = false,

    pub fn clearReveal(self: *State) void {
        self.reveal = 0;
        self.reveal_custom.clearRetainingCapacity();
    }

    pub fn customRevealed(self: *const State, i: u32) bool {
        return std.mem.indexOfScalar(u32, self.reveal_custom.items, i) != null;
    }

    fn toggleCustom(self: *State, gpa: std.mem.Allocator, i: u32) void {
        if (std.mem.indexOfScalar(u32, self.reveal_custom.items, i)) |at| {
            _ = self.reveal_custom.swapRemove(at);
        } else self.reveal_custom.append(gpa, i) catch {};
    }

    pub fn reset(self: *State) void {
        self.built_gen = std.math.maxInt(u64);
        self.sel_gen = std.math.maxInt(u64);
        self.sel_index = null;
        self.selected = .{};
        self.clearReveal();
        self.show_history = false;
        secure.zero(&self.search);
        secure.zero(&self.built_search);
        self.built_search_len = 0;
    }

    pub fn deinit(self: *State, gpa: std.mem.Allocator) void {
        self.items.deinit(gpa);
        self.reveal_custom.deinit(gpa);
        self.counts.folders.deinit(gpa);
        self.counts.collections.deinit(gpa);
    }

    pub fn select(self: *State, id: []const u8) void {
        if (!self.selected.eql(id)) {
            self.clearReveal();
            self.show_history = false;
        }
        self.selected.set(id);
        self.sel_gen = std.math.maxInt(u64);
        self.scroll_to_selected = true;
    }

    pub fn setFilter(self: *State, f: Filter, id: []const u8) void {
        self.filter = f;
        self.filter_id.set(id);
    }

    fn isFilter(self: *const State, f: Filter, id: []const u8) bool {
        return self.filter == f and (id.len == 0 or self.filter_id.eql(id));
    }
};

const Counts = struct {
    all: u32 = 0,
    favorites: u32 = 0,
    by_type: [6]u32 = @splat(0),
    no_folder: u32 = 0,
    trash: u32 = 0,
    folders: std.ArrayList(u32) = .empty,
    collections: std.ArrayList(u32) = .empty,
};

fn typeFilter(f: Filter) ?vault.CipherType {
    return switch (f) {
        .login => .login,
        .card => .card,
        .identity => .identity,
        .note => .secure_note,
        .ssh => .ssh_key,
        else => null,
    };
}

fn passes(st: *const State, cph: *const Cipher) bool {
    if (st.filter == .trash) return cph.deleted;
    if (cph.deleted) return false;
    return switch (st.filter) {
        .all => true,
        .favorites => cph.favorite,
        .folder => if (cph.folder_id) |f| st.filter_id.eql(f) else false,
        .no_folder => cph.folder_id == null and cph.organization_id == null,
        .collection => for (cph.collection_ids) |cid| {
            if (st.filter_id.eql(cid)) break true;
        } else false,
        .trash => unreachable,
        else => cph.kind == typeFilter(st.filter).?,
    };
}

/// Rebuild the view when the vault, the filter or the search changed.
fn rebuild(app: *App, v: *Vault) void {
    const st = &app.vault;
    const q_raw = std.mem.trim(u8, std.mem.sliceTo(&st.search, 0), " \t");
    var q_buf: [256]u8 = undefined;
    const q = vault.foldCase(&q_buf, q_raw[0..@min(q_raw.len, q_buf.len)]);
    defer secure.zero(&q_buf);

    const gen = app.session.vault_gen;
    if (st.built_gen == gen and st.built_filter == st.filter and st.built_filter_id.eql(st.filter_id.get()) and
        std.mem.eql(u8, st.built_search[0..st.built_search_len], q)) return;

    const vault_changed = st.built_gen != gen;
    if (vault_changed) recount(app, v);
    const view_changed = st.built_filter != st.filter or !st.built_filter_id.eql(st.filter_id.get()) or
        !std.mem.eql(u8, st.built_search[0..st.built_search_len], q);
    st.built_gen = gen;
    st.built_filter = st.filter;
    st.built_filter_id = st.filter_id;
    @memcpy(st.built_search[0..q.len], q);
    st.built_search_len = q.len;

    st.items.clearRetainingCapacity();
    st.items.ensureTotalCapacity(app.gpa, v.ciphers.len) catch return;
    for (v.ciphers, 0..) |*cph, i| {
        if (passes(st, cph) and vault.matches(cph, q)) st.items.appendAssumeCapacity(@intCast(i));
    }
    // the open item follows the view: when a filter or search leaves it out
    // of the list, the first match opens while searching, otherwise it closes
    // (a live item must not stay open under Trash, nor "Bank" under a search
    // that only lists "GitHub"). After a sync, an open item moved to or out
    // of the trash elsewhere closes too, unless it is in the editor.
    const trash_moved = vault_changed and app.editor == null and st.selected.len > 0 and for (v.ciphers) |*cph| {
        if (std.mem.eql(u8, cph.id, st.selected.get())) break cph.deleted != (st.filter == .trash);
    } else false;
    if (view_changed or trash_moved) {
        const keep = st.selected.len > 0 and for (st.items.items) |idx| {
            if (std.mem.eql(u8, v.ciphers[idx].id, st.selected.get())) break true;
        } else false;
        if (!keep) {
            if (view_changed and q.len > 0 and st.items.items.len > 0) {
                st.select(v.ciphers[st.items.items[0]].id);
            } else if (st.selected.len > 0) {
                st.selected = .{};
                st.sel_index = null;
                st.sel_gen = std.math.maxInt(u64);
                st.clearReveal();
                st.show_history = false;
            }
        }
    }
    // CJK names need the fallback font
    if (!app.cjk_loaded) for (v.ciphers) |*cph| {
        if (hasCjk(cph.plain_name) or hasCjk(cph.plain_sub)) {
            app.needCjk();
            break;
        }
    };
}

fn hasCjk(s: []const u8) bool {
    // UTF-8 lead bytes of U+2E80..U+9FFF, U+AC00..U+D7AF, U+F900..U+FAFF, U+FF00..U+FFEF
    for (s, 0..) |b, i| {
        if (b == 0xE2 and i + 1 < s.len and s[i + 1] >= 0xBA) return true;
        if (b >= 0xE3 and b <= 0xE9) return true;
        if (b >= 0xEA and b <= 0xED) return true;
        if (b == 0xEF and i + 1 < s.len and (s[i + 1] == 0xA4 or s[i + 1] == 0xA5 or s[i + 1] == 0xBC or s[i + 1] == 0xBD)) return true;
    }
    return false;
}

fn recount(app: *App, v: *Vault) void {
    var k = &app.vault.counts;
    const gpa = app.gpa;
    k.all = 0;
    k.favorites = 0;
    k.by_type = @splat(0);
    k.no_folder = 0;
    k.trash = 0;
    k.folders.resize(gpa, v.folders.len) catch return;
    @memset(k.folders.items, 0);
    k.collections.resize(gpa, v.collections.len) catch return;
    @memset(k.collections.items, 0);
    for (v.ciphers) |*cph| {
        if (cph.deleted) {
            k.trash += 1;
            continue;
        }
        k.all += 1;
        if (cph.favorite) k.favorites += 1;
        const t = @intFromEnum(cph.kind);
        if (t < k.by_type.len) k.by_type[t] += 1;
        if (cph.folder_id) |fid| {
            for (v.folders, 0..) |f, i| if (std.mem.eql(u8, f.id, fid)) {
                k.folders.items[i] += 1;
                break;
            };
        } else if (cph.organization_id == null) k.no_folder += 1;
        for (cph.collection_ids) |cid| {
            for (v.collections, 0..) |col, i| if (std.mem.eql(u8, col.id, cid)) {
                k.collections.items[i] += 1;
                break;
            };
        }
    }
}

fn resolveSelection(app: *App, v: *Vault) ?*Cipher {
    const st = &app.vault;
    if (st.selected.len == 0) return null;
    const gen = app.session.vault_gen;
    if (st.sel_gen == gen) return if (st.sel_index) |i| &v.ciphers[i] else null;
    st.sel_gen = gen;
    st.sel_index = null;
    for (v.ciphers, 0..) |*cph, i| if (std.mem.eql(u8, cph.id, st.selected.get())) {
        st.sel_index = @intCast(i);
        return cph;
    };
    // gone (deleted elsewhere): clear
    st.selected = .{};
    st.clearReveal();
    return null;
}

pub fn typeIcon(t: vault.CipherType) [*:0]const u8 {
    return switch (t) {
        .login => c.CUI_ICON_GLOBE,
        .card => c.CUI_ICON_CREDIT_CARD,
        .identity => c.CUI_ICON_USER,
        .secure_note => c.CUI_ICON_FILE_TEXT,
        .ssh_key => c.CUI_ICON_KEY_ROUND,
        _ => c.CUI_ICON_FILE,
    };
}

// ===================================================================== screen

pub fn emptyScreen(app: *App, ui: x.Ui) void {
    x.column(ui, x.o(c.cui_box, .{ .width = x.fill, .height = x.fill, .@"align" = c.CUI_ALIGN_CENTER, .justify = c.CUI_JUSTIFY_CENTER, .gap = 12 }));
    if (app.busy()) {
        c.cui_spinner(ui, 28);
        x.text(ui, "Syncing your vault…", x.o(c.cui_text_opts, .{ .color = x.secondary }));
    } else {
        if (c.cui_empty_state_ex(ui, "No vault data", &x.o(c.cui_empty_opts, .{ .icon = c.CUI_ICON_REFRESH_CW, .description = "The vault could not be loaded.", .action = "Sync now" }))) app.syncNow();
    }
    x.end(ui);
}

pub fn screen(app: *App, ui: x.Ui, v: *Vault) void {
    rebuild(app, v);
    shortcuts(app, ui, v);
    x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .height = x.fill, .gap = 0, .@"align" = c.CUI_ALIGN_STRETCH }));
    sidebar(app, ui, v);
    list(app, ui, v);
    details(app, ui, v);
    x.end(ui);
}

fn shortcuts(app: *App, ui: x.Ui, v: *Vault) void {
    const P = c.CUI_MOD_PRIMARY;
    // ⌘L locks from anywhere, an open editor or dialog included
    if (c.cui_shortcut(ui, P, c.CUI_KEY_L)) return app.lockNow();
    if (app.editor != null or app.reprompt.open or app.confirm.open) return;
    if (c.cui_shortcut(ui, P, c.CUI_KEY_R)) app.syncNow();
    if (c.cui_shortcut(ui, P, c.CUI_KEY_N)) editor.openNew(app, v, .login);
    if (c.cui_shortcut(ui, P, c.CUI_KEY_G)) app.gen.openStandalone();
    if (c.cui_shortcut(ui, P, c.CUI_KEY_COMMA)) app.settings_ui.open = true;
    const st = &app.vault;
    // arrows move through the list (also while typing in the search field)
    if (st.items.items.len > 0) {
        var pos: ?usize = null;
        if (st.sel_index) |si| for (st.items.items, 0..) |idx, i| if (idx == si) {
            pos = i;
            break;
        };
        var next: ?usize = null;
        if (c.cui_key_pressed(ui, c.CUI_KEY_DOWN)) next = if (pos) |p| @min(p + 1, st.items.items.len - 1) else 0;
        if (c.cui_key_pressed(ui, c.CUI_KEY_UP)) next = if (pos) |p| p -| 1 else 0;
        if (next) |n| st.select(v.ciphers[st.items.items[n]].id);
    }
    if (c.cui_key_pressed(ui, c.CUI_KEY_ESCAPE) and st.search[0] != 0) secure.zero(&st.search);
    // copy shortcuts of the official desktop app
    if (resolveSelection(app, v)) |cph| {
        if (c.cui_shortcut(ui, P, c.CUI_KEY_U) and !c.cui_wants_keyboard(ui)) copyField(app, v, cph, .username);
        if (c.cui_shortcut(ui, P, c.CUI_KEY_P) and !c.cui_wants_keyboard(ui)) requestSecret(app, cph, .{ .copy = .password });
        if (c.cui_shortcut(ui, P, c.CUI_KEY_T) and !c.cui_wants_keyboard(ui)) requestSecret(app, cph, .copy_totp);
        if (c.cui_shortcut(ui, P, c.CUI_KEY_E) and !cph.deleted) requestSecret(app, cph, .edit);
    }
}

// --------------------------------------------------------------------- sidebar

fn nav(app: *App, ui: x.Ui, label: []const u8, icon: [*:0]const u8, count: u32, f: Filter, id: []const u8) void {
    const st = &app.vault;
    const badge: ?[*:0]const u8 = if (count > 0) app.zf("{d}", .{count}) else null;
    // the group's id must differ from the scroll area's ("filters"): a shared
    // id made them share CUI state, and the sidebar would not scroll
    const clicked = c.cui_nav_item_ex(ui, app.z(label), &x.o(c.cui_nav_opts, .{ .icon = icon, .badge = badge, .selected = st.isFilter(f, id), .group = "filter-nav" }));
    x.markf(ui, "nav:{s}", .{label[0..@min(label.len, 59)]});
    if (clicked) st.setFilter(f, id);
}

fn sidebar(app: *App, ui: x.Ui, v: *Vault) void {
    const k = &app.vault.counts;
    x.column(ui, x.o(c.cui_box, .{ .width = x.px(232), .height = x.fill, .bg = x.surface_muted, .pad = 10, .gap = 2 }));
    // account
    x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 8, .pad_x = 6, .pad_y = 6 }));
    c.cui_avatar_ex(ui, app.z(if (v.name.len > 0) v.name else v.email), &x.o(c.cui_avatar_opts, .{ .size = 28 }));
    x.column(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 0 }));
    x.text(ui, app.z(if (v.name.len > 0) v.name else v.email), x.o(c.cui_text_opts, .{ .font = c.CUI_FONT_MEDIUM, .nowrap = true, .size = 12.5 }));
    x.text(ui, app.z(v.email), x.o(c.cui_text_opts, .{ .color = x.muted, .nowrap = true, .size = 11 }));
    x.end(ui);
    if (c.cui_menu_begin(ui, "Account", &x.o(c.cui_menu_opts, .{ .icon_only = true, .placement = c.CUI_PLACE_BOTTOM_END, .width = 220 }))) {
        if (c.cui_menu_item_ex(ui, "Sync now", &x.o(c.cui_menu_item_opts, .{ .icon = c.CUI_ICON_REFRESH_CW, .shortcut = "⌘R" }))) app.syncNow();
        if (c.cui_menu_item_ex(ui, "Password generator", &x.o(c.cui_menu_item_opts, .{ .icon = c.CUI_ICON_SPARKLES, .shortcut = "⌘G" }))) app.gen.openStandalone();
        if (c.cui_menu_item_ex(ui, "Folders", &x.o(c.cui_menu_item_opts, .{ .icon = c.CUI_ICON_FOLDER }))) app.folders_ui.open = true;
        if (c.cui_menu_item_ex(ui, "Settings", &x.o(c.cui_menu_item_opts, .{ .icon = c.CUI_ICON_SETTINGS, .shortcut = "⌘," }))) app.settings_ui.open = true;
        c.cui_menu_separator(ui);
        if (c.cui_menu_item_ex(ui, "Lock", &x.o(c.cui_menu_item_opts, .{ .icon = c.CUI_ICON_LOCK, .shortcut = "⌘L" }))) app.lockNow();
        if (c.cui_menu_item_ex(ui, "Log out", &x.o(c.cui_menu_item_opts, .{ .icon = c.CUI_ICON_LOG_OUT, .danger = true }))) app.confirm.ask(.logout, "", "Log out?", "You will need your master password and two-step login to sign in again. Items stay on the server.");
        c.cui_menu_end(ui);
    }
    x.end(ui);
    c.cui_gap(ui, 6);

    c.cui_scroll_begin(ui, &x.o(c.cui_scroll_opts, .{ .id = "filters", .height = x.fill, .gap = 1 }));
    nav(app, ui, "All items", c.CUI_ICON_LAYERS, k.all, .all, "");
    nav(app, ui, "Favorites", c.CUI_ICON_STAR, k.favorites, .favorites, "");
    c.cui_nav_section(ui, "Types");
    nav(app, ui, "Login", c.CUI_ICON_GLOBE, k.by_type[1], .login, "");
    nav(app, ui, "Card", c.CUI_ICON_CREDIT_CARD, k.by_type[3], .card, "");
    nav(app, ui, "Identity", c.CUI_ICON_USER, k.by_type[4], .identity, "");
    nav(app, ui, "Secure note", c.CUI_ICON_FILE_TEXT, k.by_type[2], .note, "");
    nav(app, ui, "SSH key", c.CUI_ICON_KEY_ROUND, k.by_type[5], .ssh, "");
    c.cui_nav_section(ui, "Folders");
    for (v.folders, 0..) |f, i| nav(app, ui, f.name, c.CUI_ICON_FOLDER, if (i < k.folders.items.len) k.folders.items[i] else 0, .folder, f.id);
    nav(app, ui, "No folder", c.CUI_ICON_FOLDER_OPEN, k.no_folder, .no_folder, "");
    if (v.collections.len > 0) {
        c.cui_nav_section(ui, "Collections");
        for (v.collections, 0..) |col, i| {
            const label = if (v.orgs.len > 1) std.fmt.allocPrint(app.fa(), "{s} · {s}", .{ v.orgName(col.org_id), col.name }) catch col.name else col.name;
            nav(app, ui, label, c.CUI_ICON_BUILDING_2, if (i < k.collections.items.len) k.collections.items[i] else 0, .collection, col.id);
        }
    }
    c.cui_gap(ui, 6);
    nav(app, ui, "Trash", c.CUI_ICON_TRASH_2, k.trash, .trash, "");
    c.cui_scroll_end(ui);

    // status line
    x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 6, .pad_x = 6, .pad_top = 6 }));
    if (app.busy()) {
        c.cui_spinner(ui, 12);
        x.text(ui, "Syncing…", x.o(c.cui_text_opts, .{ .color = x.muted, .size = 11 }));
        x.markText(ui, "status.sync", "Syncing…");
    } else if (app.sync_error[0] != 0) {
        // a failed sync (often one started in the background) says so here,
        // not in a toast; the reason is in the tooltip
        x.text(ui, "Sync failed", x.o(c.cui_text_opts, .{ .color = x.danger, .size = 11, .nowrap = true }));
        x.tooltip(ui, @ptrCast(&app.sync_error));
        x.markText(ui, "status.sync", "Sync failed");
        if (x.hit(ui, "status.retry", x.button(ui, "Retry", x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_LINK, .size = c.CUI_SIZE_SM })))) app.syncNow();
    } else {
        const label = syncedAgo(app);
        x.text(ui, label, x.o(c.cui_text_opts, .{ .color = x.muted, .size = 11, .nowrap = true }));
        x.markText(ui, "status.sync", std.mem.span(label));
    }
    c.cui_spacer(ui);
    if (x.hit(ui, "status.lock", x.iconButton(ui, c.CUI_ICON_LOCK, "Lock (⌘L)", .{}))) app.lockNow();
    x.end(ui);
    x.end(ui);
}

fn syncedAgo(app: *App) [*:0]const u8 {
    if (app.last_sync_ms == 0) return "Offline copy";
    const secs = @divFloor(core.session.unixMs() - app.last_sync_ms, 1000);
    // refresh the label once a minute
    c.cui_request_wakeup(app.ui, 60);
    if (secs < 60) return "Synced just now";
    if (secs < 3600) return app.zf("Synced {d} min ago", .{@divFloor(secs, 60)});
    return app.zf("Synced {d} h ago", .{@divFloor(secs, 3600)});
}

// --------------------------------------------------------------------- list

const row_h = 52;

fn list(app: *App, ui: x.Ui, v: *Vault) void {
    const st = &app.vault;
    x.column(ui, x.o(c.cui_box, .{ .width = x.px(330), .height = x.fill, .pad = 10, .gap = 8 }));
    x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 6 }));
    _ = c.cui_search_ex(ui, "search", &st.search, st.search.len, &x.o(c.cui_input_opts, .{ .placeholder = "Search vault", .width = x.fill, .autofocus = true }));
    x.mark(ui, "list.search");
    if (st.filter != .trash) {
        if (c.cui_menu_begin(ui, "New", &x.o(c.cui_menu_opts, .{ .icon = c.CUI_ICON_PLUS, .variant = c.CUI_BUTTON_PRIMARY, .icon_only = true, .placement = c.CUI_PLACE_BOTTOM_END, .width = 180 }))) {
            inline for (.{ .{ "Login", vault.CipherType.login }, .{ "Card", vault.CipherType.card }, .{ "Identity", vault.CipherType.identity }, .{ "Secure note", vault.CipherType.secure_note } }) |e| {
                if (c.cui_menu_item_ex(ui, e[0], &x.o(c.cui_menu_item_opts, .{ .icon = typeIcon(e[1]) }))) editor.openNew(app, v, e[1]);
            }
            c.cui_menu_end(ui);
        }
    }
    x.end(ui);

    const items = st.items.items;
    if (items.len == 0) {
        x.column(ui, x.o(c.cui_box, .{ .width = x.fill, .height = x.fill, .justify = c.CUI_JUSTIFY_CENTER }));
        _ = c.cui_empty_state_ex(ui, if (st.search[0] != 0) "No matching items" else if (st.filter == .trash) "Trash is empty" else "No items", &x.o(c.cui_empty_opts, .{ .icon = if (st.filter == .trash) c.CUI_ICON_TRASH_2 else c.CUI_ICON_SEARCH }));
        x.end(ui);
    } else {
        const view_h = c.cui_get_rect(ui, c.cui_make_id(ui, "items")).h;
        var first: c_int = 0;
        var last: c_int = 0;
        c.cui_virtual_list_begin(ui, "items", @intCast(items.len), row_h, x.fill, &first, &last);
        var i: usize = @intCast(first);
        while (i < @as(usize, @intCast(last))) : (i += 1) {
            const cph = &v.ciphers[items[i]];
            c.cui_push_id_int(ui, @intCast(items[i]));
            const selected = st.selected.eql(cph.id);
            const trailing: ?[*:0]const u8 = if (cph.organization_id != null) "Org" else null;
            var nb: [256]u8 = undefined;
            if (c.cui_list_item_ex(ui, app.z(vault.displayName(&nb, cph.plain_name)), &x.o(c.cui_list_item_opts, .{
                .icon = typeIcon(cph.kind),
                .subtitle = app.z(if (cph.plain_sub.len > 0) cph.plain_sub else cph.kind.label()),
                .trailing = trailing,
                .selected = selected,
            }))) {
                st.select(cph.id);
                st.scroll_to_selected = false;
            }
            c.cui_pop_id(ui);
        }
        c.cui_virtual_list_end(ui);
        // keep the selection in view after keyboard moves; the list builds
        // two rows beyond each visible edge, which gives the scroll offset
        if (st.scroll_to_selected) {
            st.scroll_to_selected = false;
            if (st.sel_index) |si| for (items, 0..) |idx, pos| if (idx == si) {
                const top: f32 = @floatFromInt(pos * row_h);
                const sy: f32 = if (first == 0) 0 else @floatFromInt((first + 2) * row_h);
                if (top < sy) c.cui_scroll_to(ui, "items", top) else if (view_h > 0 and top + row_h > sy + view_h) c.cui_scroll_to(ui, "items", top + row_h - view_h);
                break;
            };
        }
    }
    x.text(ui, app.zf("{d} item{s}", .{ items.len, if (items.len == 1) "" else "s" }), x.o(c.cui_text_opts, .{ .color = x.muted, .size = 11, .@"align" = c.CUI_TEXT_CENTER }));
    x.end(ui);
}

// --------------------------------------------------------------------- details

/// What a secret action wants; re-prompted items ask for the master password first.
pub const Action = union(enum) {
    none,
    reveal: FieldKind,
    reveal_custom: u32,
    reveal_history,
    copy: FieldKind,
    copy_custom: u32,
    copy_history: u32,
    copy_totp,
    copy_notes,
    /// passing the re-prompt is what shows them
    reveal_notes,
    edit,
    delete,
};

pub fn requestSecret(app: *App, cph: *const Cipher, a: Action) void {
    if (cph.reprompt and !app.reprompt.passed(cph.id)) {
        app.reprompt.ask(cph.id, a);
        return;
    }
    app.reprompt.pending = a;
    app.reprompt.pending_id.set(cph.id);
    c.cui_request_redraw(app.ui); // runs at the top of the next frame
}

/// Run the action `requestSecret` let through (now or after the re-prompt).
fn runPending(app: *App, v: *Vault, cph: *Cipher) void {
    const a = app.reprompt.takeFor(cph.id) orelse return;
    const st = &app.vault;
    switch (a) {
        .none => {},
        .reveal => |k| st.reveal ^= @as(u64, 1) << @intCast(@intFromEnum(k)),
        .reveal_custom => |i| st.toggleCustom(app.gpa, i),
        .reveal_history => st.reveal ^= @as(u64, 1) << history_bit,
        .copy => |k| copyField(app, v, cph, k),
        .copy_custom => |i| copyCustom(app, v, cph, i),
        .copy_history => |i| copyHistory(app, v, cph, i),
        .copy_totp => copyTotp(app, v, cph),
        .copy_notes => if (cph.notes) |n| if (decrypt(app, v, cph, n)) |notes| if (notes.len > 0) app.copySecret(notes, "Notes"),
        .reveal_notes => {},
        .edit => editor.openEdit(app, v, cph),
        .delete => app.confirm.ask(if (cph.deleted) .delete_forever else .delete, cph.id, if (cph.deleted) "Delete forever?" else "Move to trash?", if (cph.deleted) "The item is removed from the server. This cannot be undone." else "You can restore it from the trash."),
    }
}

/// the password history's bit in `State.reveal` (past every FieldKind)
const history_bit = 63;
comptime {
    std.debug.assert(@typeInfo(FieldKind).@"enum".field_names.len < history_bit);
}

fn revealed(app: *App, bit: u6) bool {
    return app.vault.reveal & (@as(u64, 1) << bit) != 0;
}

fn decrypt(app: *App, v: *Vault, cph: *const Cipher, enc: []const u8) ?[]u8 {
    return v.decryptValue(app.fa(), cph, enc) catch null;
}

/// What an organization's "hide passwords" keeps from this member: every
/// secret value (password, TOTP key, card number and code, SSH private key),
/// hidden custom fields and the password history. The view, the copy
/// buttons and the shortcuts all ask here.
fn hiddenFromMe(cph: *const Cipher, k: FieldKind) bool {
    return !cph.view_password and k.info().secret;
}

fn copyField(app: *App, v: *Vault, cph: *const Cipher, k: FieldKind) void {
    if (hiddenFromMe(cph, k)) return;
    const enc = cph.field(k) orelse return;
    const val = decrypt(app, v, cph, enc) orelse return;
    if (val.len == 0) return;
    app.copySecret(val, k.info().label);
}

fn copyHistory(app: *App, v: *Vault, cph: *const Cipher, i: u32) void {
    if (i >= cph.history.len or !cph.view_password) return;
    const val = decrypt(app, v, cph, cph.history[i].password) orelse return;
    app.copySecret(val, "Password");
}

fn copyCustom(app: *App, v: *Vault, cph: *const Cipher, i: u32) void {
    if (i >= cph.custom.len) return;
    if (!cph.view_password and cph.custom[i].type == .hidden) return;
    const enc = cph.custom[i].value orelse return;
    const val = decrypt(app, v, cph, enc) orelse return;
    app.copySecret(val, "Value");
}

fn copyTotp(app: *App, v: *Vault, cph: *const Cipher) void {
    if (hiddenFromMe(cph, .totp)) return;
    var buf: [16]u8 = undefined;
    defer secure.zero(&buf);
    const code = totpCode(app, v, cph, &buf, null, null) orelse return;
    app.copySecret(code, "Verification code");
}

fn totpCode(app: *App, v: *Vault, cph: *const Cipher, out: *[16]u8, left: ?*u32, period: ?*u32) ?[]u8 {
    const enc = cph.field(.totp) orelse return null;
    const seed = decrypt(app, v, cph, enc) orelse return null;
    var p = core.totp.parse(app.gpa, seed) catch return null;
    defer p.deinit(app.gpa);
    const now = core.session.unixNow();
    if (left) |l| l.* = core.totp.remaining(&p, now);
    if (period) |pp| pp.* = p.period;
    return core.totp.code(&p, now, out);
}

fn details(app: *App, ui: x.Ui, v: *Vault) void {
    x.column(ui, x.o(c.cui_box, .{ .width = x.fill, .height = x.fill, .bg = x.background, .border = 0 }));
    defer x.end(ui);
    const cph = resolveSelection(app, v) orelse {
        x.column(ui, x.o(c.cui_box, .{ .width = x.fill, .height = x.fill, .justify = c.CUI_JUSTIFY_CENTER }));
        _ = c.cui_empty_state_ex(ui, "No item selected", &x.o(c.cui_empty_opts, .{ .icon = c.CUI_ICON_SHIELD, .description = "Choose an item on the left. ⌘N adds a login." }));
        x.end(ui);
        return;
    };
    runPending(app, v, cph);

    // header
    x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .pad_x = 20, .pad_y = 14, .gap = 10 }));
    c.cui_icon(ui, typeIcon(cph.kind), 22, x.secondary);
    x.column(ui, x.o(c.cui_box, .{ .id = "detail.title", .width = x.fill, .gap = 0 }));
    // one line, cut with an ellipsis: the action buttons keep their place
    var nb: [1024]u8 = undefined;
    x.text(ui, app.z(vault.displayName(&nb, cph.plain_name)), x.o(c.cui_text_opts, .{ .font = c.CUI_FONT_MEDIUM, .size = 17, .nowrap = true, .width = x.fill }));
    x.text(ui, app.z(cph.kind.label()), x.o(c.cui_text_opts, .{ .color = x.muted, .size = 11.5, .nowrap = true, .width = x.fill }));
    x.end(ui);
    x.markLabel(ui, "detail.title", "detail.title");
    if (cph.favorite) c.cui_icon(ui, c.CUI_ICON_STAR, 16, x.warning);
    if (cph.reprompt) {
        c.cui_icon(ui, c.CUI_ICON_LOCK, 14, x.muted);
        x.tooltip(ui, "Master password re-prompt");
    }
    // a change queues behind a background sync: only one already waiting
    // greys these out
    const busy = !app.canSubmit();
    if (cph.deleted) {
        if (cph.can_restore and x.button(ui, "Restore", x.o(c.cui_button_opts, .{ .icon = c.CUI_ICON_UNDO_2, .size = c.CUI_SIZE_SM, .disabled = busy }))) {
            var j = Job.init(.restore);
            j.id = j.dupe(cph.id);
            _ = app.submit(j);
        }
    } else {
        // read-only items too: their folder and Favorite are the member's
        if (x.hit(ui, "detail.edit", x.button(ui, "Edit", x.o(c.cui_button_opts, .{ .icon = c.CUI_ICON_PENCIL, .size = c.CUI_SIZE_SM, .disabled = busy, .shortcut = "⌘E" })))) requestSecret(app, cph, .edit);
    }
    if (cph.can_delete) {
        if (x.hit(ui, "detail.delete", x.iconButton(ui, c.CUI_ICON_TRASH_2, if (cph.deleted) "Delete forever" else "Move to trash", .{ .disabled = busy }))) requestSecret(app, cph, .delete);
    }
    x.end(ui);
    c.cui_separator(ui);

    c.cui_scroll_begin(ui, &x.o(c.cui_scroll_opts, .{ .id = "detail", .height = x.fill, .pad = 20, .gap = 14 }));
    defer c.cui_scroll_end(ui);

    if (cph.decrypt_error) x.alert(ui, "This item could not be decrypted", "Its key does not match this account or organization.", c.CUI_TONE_DANGER);

    // fields of the type
    const kinds = FieldKind.forType(cph.kind);
    var any = false;
    for (kinds) |k| if (cph.field(k) != null) {
        any = true;
        break;
    };
    if (any) {
        section(ui, "Item details");
        _ = c.cui_card_begin(ui, &x.o(c.cui_card_opts, .{ .width = x.fill, .pad = 4, .gap = 0 }));
        var first = true;
        for (kinds) |k| {
            const enc = cph.field(k) orelse continue;
            if (!first) c.cui_separator(ui);
            first = false;
            if (k == .totp) {
                // the code is the secret's product: hidden with it
                if (hiddenFromMe(cph, .totp)) {
                    rowBegin(ui);
                    labelValue(app, ui, "Verification code (TOTP)", "Hidden by your organization", false);
                    x.end(ui);
                } else totpRow(app, ui, v, cph);
                continue;
            }
            fieldRow(app, ui, v, cph, k, enc);
        }
        c.cui_card_end(ui);
    }

    // websites
    if (cph.uris.len > 0) {
        section(ui, "Websites");
        _ = c.cui_card_begin(ui, &x.o(c.cui_card_opts, .{ .width = x.fill, .pad = 4, .gap = 0 }));
        for (cph.uris, 0..) |u, i| {
            if (i > 0) c.cui_separator(ui);
            c.cui_push_id_int(ui, @intCast(i));
            rowBegin(ui);
            labelValue(app, ui, "Website", u.plain, false);
            if (launchable(u.plain)) {
                if (x.iconButton(ui, c.CUI_ICON_EXTERNAL_LINK, "Open in browser", .{})) {
                    const url = if (std.mem.indexOf(u8, u.plain, "://") == null) app.zf("https://{s}", .{u.plain}) else app.z(u.plain);
                    c.bwp_open_url(url);
                }
            }
            if (x.hitf(ui, "detail.copy.uri{d}", .{i}, x.iconButton(ui, c.CUI_ICON_COPY, "Copy", .{}))) app.copySecret(u.plain, "Website");
            x.end(ui);
            c.cui_pop_id(ui);
        }
        c.cui_card_end(ui);
    }

    // notes: a re-prompted item's only after the master password
    if (cph.notes) |n| if (cph.reprompt and !app.reprompt.passed(cph.id)) {
        section(ui, "Notes");
        _ = c.cui_card_begin(ui, &x.o(c.cui_card_opts, .{ .width = x.fill, .pad = 14, .gap = 6 }));
        x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 8 }));
        x.text(ui, "Hidden: this item asks for your master password.", x.o(c.cui_text_opts, .{ .color = x.muted, .width = x.fill }));
        if (x.hit(ui, "detail.show.notes", x.iconButton(ui, c.CUI_ICON_EYE, "Show notes", .{}))) requestSecret(app, cph, .reveal_notes);
        if (x.hit(ui, "detail.copy.notes", x.iconButton(ui, c.CUI_ICON_COPY, "Copy notes", .{}))) requestSecret(app, cph, .copy_notes);
        x.end(ui);
        c.cui_card_end(ui);
    } else if (decrypt(app, v, cph, n)) |notes| if (notes.len > 0) {
        section(ui, "Notes");
        _ = c.cui_card_begin(ui, &x.o(c.cui_card_opts, .{ .width = x.fill, .pad = 14, .gap = 6 }));
        x.column(ui, x.o(c.cui_box, .{ .id = "notes.text", .width = x.fill }));
        x.text(ui, app.z(notes), x.o(c.cui_text_opts, .{ .width = x.fill }));
        x.end(ui);
        x.markLabel(ui, "detail.notes.text", "notes.text"); // the notes in clear
        x.row(ui, x.o(c.cui_box, .{ .width = x.fill }));
        c.cui_spacer(ui);
        if (x.hit(ui, "detail.copy.notes", x.iconButton(ui, c.CUI_ICON_COPY, "Copy notes", .{}))) requestSecret(app, cph, .copy_notes);
        x.end(ui);
        c.cui_card_end(ui);
    };

    // custom fields
    if (cph.custom.len > 0) {
        section(ui, "Custom fields");
        _ = c.cui_card_begin(ui, &x.o(c.cui_card_opts, .{ .width = x.fill, .pad = 4, .gap = 0 }));
        for (cph.custom, 0..) |f, i| {
            if (i > 0) c.cui_separator(ui);
            customRow(app, ui, v, cph, f, @intCast(i));
        }
        c.cui_card_end(ui);
    }

    // attachments, passkey
    if (cph.attachments.len > 0) {
        section(ui, "Attachments");
        _ = c.cui_card_begin(ui, &x.o(c.cui_card_opts, .{ .width = x.fill, .pad = 4, .gap = 0 }));
        for (cph.attachments, 0..) |a, i| {
            if (i > 0) c.cui_separator(ui);
            const name = if (a.file_name) |fnm| decrypt(app, v, cph, fnm) orelse "(encrypted name)" else "(no name)";
            _ = c.cui_list_item_ex(ui, app.z(name), &x.o(c.cui_list_item_opts, .{ .icon = c.CUI_ICON_FILE, .trailing = app.z(a.size_name) }));
        }
        c.cui_card_end(ui);
        x.text(ui, "Attachments are downloaded from the web vault.", x.o(c.cui_text_opts, .{ .color = x.muted, .size = 11 }));
    }
    if (cph.passkeys > 0) {
        x.row(ui, x.o(c.cui_box, .{ .gap = 8 }));
        c.cui_icon(ui, c.CUI_ICON_FINGERPRINT, 16, x.accent);
        x.text(ui, "Passkey saved (sign in with it from a browser with the Bitwarden extension).", x.o(c.cui_text_opts, .{ .color = x.secondary, .size = 12 }));
        x.end(ui);
    }

    // password history
    if (cph.history.len > 0) {
        if (c.cui_accordion_begin(ui, app.zf("Password history ({d})", .{cph.history.len}), &app.vault.show_history)) {
            // old passwords are secrets like the current one: the same
            // re-prompt, and hidden where the collection hides passwords
            const show = cph.view_password and revealed(app, history_bit);
            for (cph.history, 0..) |h, i| {
                c.cui_push_id_int(ui, @intCast(i));
                rowBegin(ui);
                const val = if (show) decrypt(app, v, cph, h.password) orelse "[decryption error]" else "••••••••";
                const when = shortDate(app, h.last_used);
                labelValue(app, ui, when, val, true);
                if (x.probe != null) {
                    var dn: [32]u8 = undefined;
                    x.markText(ui, std.fmt.bufPrint(&dn, "detail.history.date{d}", .{i}) catch "", when);
                }
                if (cph.view_password and x.hitf(ui, "detail.copy.history{d}", .{i}, x.iconButton(ui, c.CUI_ICON_COPY, "Copy", .{})))
                    requestSecret(app, cph, .{ .copy_history = @intCast(i) });
                x.end(ui);
                c.cui_pop_id(ui);
            }
            if (cph.view_password and x.hit(ui, "detail.history.show", x.button(ui, if (show) "Hide" else "Show passwords", x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_LINK, .size = c.CUI_SIZE_SM }))))
                requestSecret(app, cph, .reveal_history);
            c.cui_accordion_end(ui);
        }
    }

    // where it lives, when it changed
    section(ui, "Item history");
    _ = c.cui_card_begin(ui, &x.o(c.cui_card_opts, .{ .width = x.fill, .pad = 14, .gap = 4, .muted = true }));
    if (cph.organization_id) |oid| meta(app, ui, "Owner", v.orgName(oid));
    if (cph.folder_id) |fid| if (v.folderName(fid)) |fname| meta(app, ui, "Folder", fname);
    for (cph.collection_ids) |cid| for (v.collections) |col| if (std.mem.eql(u8, col.id, cid)) meta(app, ui, "Collection", col.name);
    meta(app, ui, "Updated", shortDate(app, cph.revision_date));
    meta(app, ui, "Created", shortDate(app, cph.creation_date));
    if (cph.password_revision) |pr| meta(app, ui, "Password updated", shortDate(app, pr));
    c.cui_card_end(ui);
}

fn section(ui: x.Ui, title: [*:0]const u8) void {
    x.text(ui, title, x.o(c.cui_text_opts, .{ .font = c.CUI_FONT_MEDIUM, .size = 12, .color = x.secondary }));
}

fn meta(app: *App, ui: x.Ui, label: []const u8, value: []const u8) void {
    x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 8 }));
    x.text(ui, app.z(label), x.o(c.cui_text_opts, .{ .color = x.muted, .size = 11.5, .width = x.px(120) }));
    x.text(ui, app.z(value), x.o(c.cui_text_opts, .{ .size = 11.5, .nowrap = true, .width = x.fill }));
    if (x.probe != null) {
        var nb: [64]u8 = undefined;
        x.markText(ui, std.fmt.bufPrint(&nb, "detail.meta:{s}", .{label}) catch "", value);
    }
    x.end(ui);
}

/// "2026-11-10T09:30:12.345Z" in the Mac's locale and time zone, as they
/// are at this frame ("10 Nov 2026 at 15:15"); "2026-11-10 09:30 UTC" if
/// macOS cannot format it.
fn shortDate(app: *App, iso: []const u8) []const u8 {
    const buf = app.fa().alloc(u8, 96) catch return iso;
    const n = c.bwp_format_date(iso.ptr, iso.len, buf.ptr, buf.len);
    if (n > 0) return buf[0..n];
    if (iso.len >= 16 and iso[10] == 'T')
        return std.fmt.allocPrint(app.fa(), "{s} {s} UTC", .{ iso[0..10], iso[11..16] }) catch iso;
    return iso;
}

fn rowBegin(ui: x.Ui) void {
    x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .pad_x = 12, .pad_y = 8, .gap = 4 }));
}

fn labelValue(app: *App, ui: x.Ui, label: []const u8, value: []const u8, mono: bool) void {
    x.column(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 2 }));
    x.caption(ui, app.z(label));
    x.text(ui, app.z(if (value.len > 0) value else " "), x.o(c.cui_text_opts, .{ .font = if (mono) c.CUI_FONT_MONO else c.CUI_FONT_BODY, .width = x.fill }));
    x.end(ui);
}

fn fieldRow(app: *App, ui: x.Ui, v: *Vault, cph: *Cipher, k: FieldKind, enc: []const u8) void {
    const info = k.info();
    const can_see = cph.view_password or !info.secret;
    c.cui_push_id_int(ui, @intFromEnum(k));
    defer c.cui_pop_id(ui);
    rowBegin(ui);
    defer x.end(ui);
    const bit: u6 = @intCast(@intFromEnum(k));
    const show = !info.secret or revealed(app, bit);
    const plain: []const u8 = if (show) decrypt(app, v, cph, enc) orelse "[decryption error]" else "••••••••";
    const value = if (k == .brand) editor.brandLabel(plain) else plain;
    const mono = info.secret or k == .number or k == .ssh_public_key or k == .ssh_fingerprint;
    labelValue(app, ui, info.label, value, mono);
    if (info.secret and can_see) {
        if (x.iconButton(ui, if (show) c.CUI_ICON_EYE_OFF else c.CUI_ICON_EYE, if (show) "Hide" else "Show", .{})) requestSecret(app, cph, .{ .reveal = k });
    }
    if (can_see) {
        if (x.hitf(ui, "detail.copy.{t}", .{k}, x.iconButton(ui, c.CUI_ICON_COPY, app.zf("Copy {s}", .{info.label}), .{}))) {
            if (info.secret) requestSecret(app, cph, .{ .copy = k }) else copyField(app, v, cph, k);
        }
    }
}

fn totpRow(app: *App, ui: x.Ui, v: *Vault, cph: *Cipher) void {
    c.cui_push_id(ui, "totp");
    defer c.cui_pop_id(ui);
    rowBegin(ui);
    defer x.end(ui);
    var buf: [16]u8 = undefined;
    defer secure.zero(&buf);
    var left: u32 = 30;
    var period: u32 = 30;
    if (cph.reprompt and !app.reprompt.passed(cph.id)) {
        labelValue(app, ui, "Verification code (TOTP)", "••• •••", true);
    } else if (totpCode(app, v, cph, &buf, &left, &period)) |code| {
        // "123456" -> "123 456"
        const shown = if (code.len == 6) app.zf("{s} {s}", .{ code[0..3], code[3..6] }) else app.z(code);
        labelValue(app, ui, "Verification code (TOTP)", std.mem.span(shown), true);
        countdown(ui, left, period);
        c.cui_request_wakeup(ui, 1.0);
    } else {
        labelValue(app, ui, "Authenticator key", "Invalid authenticator key", false);
    }
    if (x.hit(ui, "detail.copy.totp", x.iconButton(ui, c.CUI_ICON_COPY, "Copy verification code", .{}))) requestSecret(app, cph, .copy_totp);
}

/// The TOTP countdown: a ring that empties over the period with the seconds
/// left in the middle (CUI's progress ring prints a percentage plus a
/// caption, which do not fit at this size).
const Countdown = extern struct { left: u32, period: u32 };

fn countdown(ui: x.Ui, left: u32, period: u32) void {
    const d: Countdown = .{ .left = left, .period = @max(period, 1) };
    _ = c.cui_canvas(ui, "totp-countdown", x.px(30), x.px(30), paintCountdown, &d, @sizeOf(Countdown));
}

fn paintCountdown(ui: ?*c.cui_ctx, r: c.cui_rect, user: ?*anyopaque) callconv(.c) void {
    const d: *const Countdown = @ptrCast(@alignCast(user.?));
    const size = @min(r.w, r.h);
    const center: c.cui_vec2 = .{ .x = r.x + r.w / 2, .y = r.y + r.h / 2 };
    const thick: f32 = 3;
    const rad = size / 2 - thick / 2 - 0.5;
    const tau = 2 * std.math.pi;
    c.cui_draw_arc(ui, center, rad, 0, tau, thick, x.tok(c.CUI_TOKEN_CONTROL_TRACK));
    const frac = core.totp.ringFraction(d.left, d.period);
    const col = if (d.left <= 5) x.danger else x.tok(c.CUI_TOKEN_CONTROL_ON);
    if (frac > 0) c.cui_draw_arc(ui, center, rad, -std.math.pi / 2.0, -std.math.pi / 2.0 + tau * frac, thick, col);
    var buf: [8]u8 = undefined;
    const t = std.fmt.bufPrint(&buf, "{d}", .{d.left}) catch return;
    const fs: f32 = 11;
    const m = c.cui_measure_text(ui, c.CUI_FONT_BODY, fs, t.ptr, @intCast(t.len));
    c.cui_draw_text(ui, c.CUI_FONT_BODY, fs, .{ .x = center.x - m.width / 2, .y = center.y - m.line_height / 2 }, x.secondary, t.ptr, @intCast(t.len));
}

fn customRow(app: *App, ui: x.Ui, v: *Vault, cph: *Cipher, f: vault.CustomField, i: u32) void {
    c.cui_push_id_int(ui, @intCast(1000 + @as(u64, i)));
    defer c.cui_pop_id(ui);
    rowBegin(ui);
    defer x.end(ui);
    const name = if (f.name) |n| decrypt(app, v, cph, n) orelse "[decryption error]" else "";
    switch (f.type) {
        .hidden => {
            const show = app.vault.customRevealed(i);
            const val = if (show) (if (f.value) |e| decrypt(app, v, cph, e) orelse "[decryption error]" else "") else "••••••••";
            labelValue(app, ui, name, val, true);
            if (cph.view_password) {
                if (x.iconButton(ui, if (show) c.CUI_ICON_EYE_OFF else c.CUI_ICON_EYE, if (show) "Hide" else "Show", .{})) requestSecret(app, cph, .{ .reveal_custom = i });
                if (x.hitf(ui, "detail.copy.custom:{s}", .{name}, x.iconButton(ui, c.CUI_ICON_COPY, "Copy", .{}))) requestSecret(app, cph, .{ .copy_custom = i });
            }
        },
        .boolean => {
            const val = if (f.value) |e| decrypt(app, v, cph, e) orelse "" else "";
            x.column(ui, x.o(c.cui_box, .{ .width = x.fill, .gap = 2 }));
            x.caption(ui, app.z(name));
            x.row(ui, x.o(c.cui_box, .{ .gap = 6 }));
            const on = std.mem.eql(u8, val, "true");
            c.cui_icon(ui, if (on) c.CUI_ICON_CHECK else c.CUI_ICON_X, 14, if (on) x.success else x.muted);
            x.text(ui, if (on) "Yes" else "No", x.o(c.cui_text_opts, .{}));
            x.end(ui);
            x.end(ui);
        },
        .linked => {
            const target: []const u8 = if (f.linked_id) |id| vault.linkedLabel(id) else "a field";
            labelValue(app, ui, name, std.mem.span(app.zf("Linked to {s}", .{target})), false);
        },
        else => {
            const val = if (f.value) |e| decrypt(app, v, cph, e) orelse "[decryption error]" else "";
            labelValue(app, ui, name, val, false);
            if (x.hitf(ui, "detail.copy.custom:{s}", .{name}, x.iconButton(ui, c.CUI_ICON_COPY, "Copy", .{}))) requestSecret(app, cph, .{ .copy_custom = i });
        },
    }
}

fn launchable(u: []const u8) bool {
    if (u.len == 0) return false;
    if (std.mem.indexOf(u8, u, "://")) |i| {
        const scheme = u[0..i];
        return std.ascii.eqlIgnoreCase(scheme, "https") or std.ascii.eqlIgnoreCase(scheme, "http");
    }
    // bare host names ("github.com") open over https
    return std.mem.indexOfScalar(u8, u, '.') != null and std.mem.indexOfAny(u8, u, " \t") == null;
}
