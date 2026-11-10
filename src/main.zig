//! BitwardenCUI: a native Bitwarden client on CUI.
const std = @import("std");
const core = @import("core");
const c = @import("c");
const App = @import("gui/app.zig").App;
const x = @import("gui/cuix.zig");

fn frame(ui: ?*c.cui_ctx, user: ?*anyopaque) callconv(.c) void {
    const app: *App = @ptrCast(@alignCast(user));
    app.frame(ui.?);
}

pub fn main(init: std.process.Init) !void {
    core.secure.hardenProcess();
    const gpa = core.secure.allocator;
    const env = init.environ_map;
    const app = try App.create(gpa, init.io, env.get("BWCUI_HOME"), env.get("HOME") orelse "/tmp");
    defer app.destroy();

    var renderer: c_uint = if (app.settings.renderer == .opengl) c.CUI_RENDERER_OPENGL else c.CUI_RENDERER_SOFTWARE;
    if (env.get("BWCUI_RENDERER")) |r| {
        if (std.mem.eql(u8, r, "gl")) renderer = c.CUI_RENDERER_OPENGL;
        if (std.mem.eql(u8, r, "sw")) renderer = c.CUI_RENDERER_SOFTWARE;
    }
    const desc = x.o(c.cui_app_desc, .{
        .title = "BitwardenCUI",
        .width = 1100,
        .height = 720,
        .min_width = 860,
        .min_height = 520,
        .renderer = renderer,
        .accent = c.CUI_ACCENT_BLUE,
        .follow_system_theme = app.settings.theme == .system,
        .theme = @as(c_uint, if (app.settings.theme == .dark) c.CUI_THEME_DARK else c.CUI_THEME_LIGHT),
        // CUI's own heap (text-edit state, frame arena, clipboard cache) goes
        // through the wiping allocator too
        .allocator = .{ .alloc = core.secure.cAllocWipe, .realloc = core.secure.cReallocWipe, .free = core.secure.cFreeWipe, .user = null },
    });
    _ = c.cui_app_run(&desc, frame, app);
}
