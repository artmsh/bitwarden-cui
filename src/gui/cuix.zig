//! Zig side of the CUI C API: option structs (CUI's `int _` + zeroed
//! fields convention), the size/color macros translate-c cannot carry over,
//! and a few layout shorthands.
const std = @import("std");
pub const c = @import("c");

pub const Ui = *c.cui_ctx;

pub fn o(comptime T: type, init: anytype) T {
    return std.mem.zeroInit(T, init);
}

pub const fit: c.cui_size = .{ .kind = c.CUI_SIZE_FIT, .value = 0 };
pub const fill: c.cui_size = .{ .kind = c.CUI_SIZE_GROW, .value = 1 };
pub fn grow(w: f32) c.cui_size {
    return .{ .kind = c.CUI_SIZE_GROW, .value = w };
}
pub fn px(v: f32) c.cui_size {
    return .{ .kind = c.CUI_SIZE_FIXED, .value = v };
}
pub fn pct(v: f32) c.cui_size {
    return .{ .kind = c.CUI_SIZE_PERCENT, .value = v };
}

/// Semantic color (CUI_TOKEN_COLOR).
pub fn tok(t: c_uint) c.cui_color {
    return .{ .r = @intCast(t), .g = 0xC5, .b = 0x1D, .a = 0 };
}
pub const foreground = tok(c.CUI_TOKEN_FOREGROUND);
pub const secondary = tok(c.CUI_TOKEN_TEXT_SECONDARY);
pub const muted = tok(c.CUI_TOKEN_TEXT_MUTED);
pub const accent = tok(c.CUI_TOKEN_ACCENT);
pub const danger = tok(c.CUI_TOKEN_DANGER);
pub const success = tok(c.CUI_TOKEN_SUCCESS);
pub const warning = tok(c.CUI_TOKEN_WARNING);
pub const surface = tok(c.CUI_TOKEN_SURFACE);
pub const surface_muted = tok(c.CUI_TOKEN_SURFACE_MUTED);
pub const background = tok(c.CUI_TOKEN_BACKGROUND);
pub const border_subtle = tok(c.CUI_TOKEN_BORDER_SUBTLE);

pub fn row(ui: Ui, b: c.cui_box) void {
    _ = c.cui_row_begin(ui, &b);
}
pub fn column(ui: Ui, b: c.cui_box) void {
    _ = c.cui_column_begin(ui, &b);
}
pub fn end(ui: Ui) void {
    c.cui_box_end(ui);
}

pub fn text(ui: Ui, s: [*:0]const u8, opts: c.cui_text_opts) void {
    c.cui_text_ex(ui, s, &opts);
}

pub fn button(ui: Ui, label: [*:0]const u8, opts: c.cui_button_opts) bool {
    return c.cui_button_ex(ui, label, &opts);
}

pub fn iconButton(ui: Ui, icon: [*:0]const u8, tip: [*:0]const u8, opts: c.cui_button_opts) bool {
    var b = opts;
    b.tooltip = tip;
    if (b.size == 0) b.size = c.CUI_SIZE_SM;
    return c.cui_icon_button_ex(ui, icon, &b);
}

pub fn input(ui: Ui, id: [*:0]const u8, buf: []u8, opts: c.cui_input_opts) c_int {
    return c.cui_input_ex(ui, id, buf.ptr, buf.len, &opts);
}

pub fn textarea(ui: Ui, id: [*:0]const u8, buf: []u8, opts: c.cui_input_opts) c_int {
    return c.cui_textarea_ex(ui, id, buf.ptr, buf.len, &opts);
}

pub fn checkbox(ui: Ui, label: [*:0]const u8, v: *bool) bool {
    return c.cui_checkbox_ex(ui, label, v, &o(c.cui_check_opts, .{}));
}

pub fn switch_(ui: Ui, label: [*:0]const u8, v: *bool, description: ?[*:0]const u8) bool {
    return c.cui_switch_ex(ui, label, v, &o(c.cui_check_opts, .{ .description = description }));
}

pub fn select(ui: Ui, id: [*:0]const u8, items: []const [*:0]const u8, index: *c_int, opts: c.cui_select_opts) bool {
    return c.cui_select_ex(ui, id, @ptrCast(items.ptr), @intCast(items.len), index, &opts);
}

pub fn segmented(ui: Ui, id: [*:0]const u8, items: []const [*:0]const u8, index: *c_int) bool {
    return c.cui_segmented_ex(ui, id, @ptrCast(items.ptr), @intCast(items.len), index, &o(c.cui_segmented_opts, .{}));
}

pub fn alert(ui: Ui, title: [*:0]const u8, description: ?[*:0]const u8, tone: c_uint) void {
    _ = c.cui_alert_ex(ui, title, &o(c.cui_alert_opts, .{ .description = description, .tone = tone }));
}

var last_toast: c_int = 0;

pub fn toast(ui: Ui, title: [*:0]const u8, description: ?[*:0]const u8, tone: c_uint) void {
    last_toast = c.cui_toast_ex(ui, title, &o(c.cui_toast_opts, .{ .description = description, .tone = tone, .duration = 3 }));
    if (probe) |p| {
        p.toasts += 1;
        const t = std.mem.span(title);
        const n = @min(t.len, p.last_toast.len);
        @memcpy(p.last_toast[0..n], t[0..n]);
        p.last_toast_len = n;
    }
}

/// Take down the toast on screen (toasts sit bottom-right, over the
/// footer buttons of a tall dialog).
pub fn dismissToast(ui: Ui) void {
    if (last_toast != 0) c.cui_toast_dismiss(ui, last_toast);
    last_toast = 0;
}

pub fn tooltip(ui: Ui, s: [*:0]const u8) void {
    c.cui_tooltip(ui, s);
}

/// Text field label (small, secondary).
pub fn caption(ui: Ui, s: [*:0]const u8) void {
    text(ui, s, o(c.cui_text_opts, .{ .size = 11.5, .color = secondary, .font = c.CUI_FONT_MEDIUM, .nowrap = true }));
}

pub fn dialog(ui: Ui, title: [*:0]const u8, open: *bool, opts: c.cui_dialog_opts) bool {
    return c.cui_dialog_begin(ui, title, open, &opts);
}

/// Test probe. When the harness attaches one, `mark` records where a named
/// widget was laid out, so the harness can click it through CUI's own input
/// path. Unattached (the app), `mark` is a null check.
pub const Probe = struct {
    pub const max = 2048;
    names: [max][64]u8 = undefined,
    lens: [max]u8 = @splat(0),
    rects: [max]c.cui_rect = undefined,
    seen: [max]u64 = @splat(0),
    /// text of widgets marked with markText
    texts: [max][96]u8 = undefined,
    tlens: [max]u8 = @splat(0),
    n: usize = 0,
    /// toasts shown, and the title of the last one
    toasts: u32 = 0,
    last_toast: [64]u8 = undefined,
    last_toast_len: usize = 0,
    /// bumped by the harness before each frame; `find` only returns
    /// widgets drawn in the frame that saw the current value
    frame: u64 = 1,

    pub fn find(self: *const Probe, name: []const u8) ?c.cui_rect {
        for (0..self.n) |i| if (self.seen[i] == self.frame and std.mem.eql(u8, self.names[i][0..self.lens[i]], name)) return self.rects[i];
        return null;
    }

    /// The text a markText widget showed in the current frame.
    pub fn text(self: *const Probe, name: []const u8) ?[]const u8 {
        for (0..self.n) |i| if (self.seen[i] == self.frame and std.mem.eql(u8, self.names[i][0..self.lens[i]], name)) return self.texts[i][0..self.tlens[i]];
        return null;
    }

    fn put(self: *Probe, name: []const u8, r: c.cui_rect) void {
        const nm = name[0..@min(name.len, 64)];
        const i = for (0..self.n) |i| {
            if (std.mem.eql(u8, self.names[i][0..self.lens[i]], nm)) break i;
        } else blk: {
            if (self.n < max) {
                self.n += 1;
                break :blk self.n - 1;
            }
            // full: take the place of a name not laid out in the last frames
            for (0..self.n) |i| if (self.seen[i] + 2 < self.frame) break :blk i;
            return;
        };
        @memcpy(self.names[i][0..nm.len], nm);
        self.lens[i] = @intCast(nm.len);
        self.rects[i] = r;
        self.seen[i] = self.frame;
        self.tlens[i] = 0;
    }
};
pub var probe: ?*Probe = null;

/// Name the widget just built (no-op outside the harness).
pub fn mark(ui: Ui, name: []const u8) void {
    const p = probe orelse return;
    p.put(name, c.cui_last_rect(ui));
}

/// Name a widget by the label it was built with (in the current id scope).
/// For widgets that do not set the "last" widget, such as menu items.
pub fn markLabel(ui: Ui, name: []const u8, label: [*:0]const u8) void {
    const p = probe orelse return;
    p.put(name, c.cui_get_rect(ui, c.cui_make_id(ui, label)));
}

/// Name the widget just built and record the text it shows (up to 96 bytes).
pub fn markText(ui: Ui, name: []const u8, shown: []const u8) void {
    const p = probe orelse return;
    p.put(name, c.cui_last_rect(ui));
    const nm = name[0..@min(name.len, 64)];
    for (0..p.n) |i| if (std.mem.eql(u8, p.names[i][0..p.lens[i]], nm)) {
        const n = @min(shown.len, p.texts[i].len);
        @memcpy(p.texts[i][0..n], shown[0..n]);
        p.tlens[i] = @intCast(n);
        return;
    };
}

pub fn markf(ui: Ui, comptime fmt: []const u8, args: anytype) void {
    if (probe == null) return;
    var buf: [64]u8 = undefined;
    mark(ui, std.fmt.bufPrint(&buf, fmt, args) catch return);
}

/// `if (hit(ui, "name", button(...)))`: the widget is built first (it is
/// an argument), then marked.
pub fn hit(ui: Ui, name: []const u8, clicked: bool) bool {
    mark(ui, name);
    return clicked;
}

pub fn hitf(ui: Ui, comptime fmt: []const u8, args: anytype, clicked: bool) bool {
    markf(ui, fmt, args);
    return clicked;
}
