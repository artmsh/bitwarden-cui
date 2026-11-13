//! Login, two-step login and lock screens.
const std = @import("std");
const core = @import("core");
const x = @import("cuix.zig");
const c = x.c;
const App = @import("app.zig").App;
const Job = @import("../worker.zig").Job;

const secure = core.secure;
const api = core.api;
const tfa = core.twofactor;

const servers = [_][*:0]const u8{ "bitwarden.com", "bitwarden.eu", "Self-hosted" };
const server_urls = [_][]const u8{ "https://vault.bitwarden.com", "https://vault.bitwarden.eu" };

fn ErrorText() type {
    return struct {
        buf: [512:0]u8 = @splat(0),
        fn set(self: *@This(), m: []const u8) void {
            core.store.copyZ(&self.buf, if (m.len == 0) "Something went wrong." else m);
        }
        fn clear(self: *@This()) void {
            self.buf[0] = 0;
        }
        pub fn get(self: *const @This()) ?[*:0]const u8 {
            return if (self.buf[0] == 0) null else &self.buf;
        }
    };
}

pub const Login = struct {
    choice: c_int = 0,
    url: [256:0]u8 = @splat(0),
    email: [256:0]u8 = @splat(0),
    password: [1024:0]u8 = @splat(0),
    /// the server the last attempt went to (two-step login repeats it)
    server: [256:0]u8 = @splat(0),
    err: ErrorText() = .{},

    pub fn initFrom(self: *Login, s: *const core.store.Settings) void {
        const last = std.mem.sliceTo(&s.last_server, 0);
        self.choice = 0;
        for (server_urls, 0..) |u, i| {
            if (std.ascii.eqlIgnoreCase(last, u)) self.choice = @intCast(i);
        }
        if (last.len > 0 and self.choice == 0 and !std.ascii.eqlIgnoreCase(last, server_urls[0])) {
            self.choice = 2;
            core.store.copyZ(&self.url, last);
        }
        core.store.copyZ(&self.email, std.mem.sliceTo(&s.last_email, 0));
    }

    fn serverUrl(self: *const Login) []const u8 {
        if (self.choice < 2) return server_urls[@intCast(self.choice)];
        return std.mem.trim(u8, std.mem.sliceTo(&self.url, 0), " \t\r\n");
    }

    pub fn setError(self: *Login, m: []const u8) void {
        self.err.set(m);
    }

    pub fn clearSecrets(self: *Login) void {
        secure.zero(&self.password);
        self.err.clear();
    }
};

pub const TwoFactor = struct {
    challenge: ?api.TwoFactorChallenge = null,
    provider: api.TwoFactorProvider = .authenticator,
    choice: c_int = 0,
    code: [128:0]u8 = @splat(0),
    remember: bool = false,
    err: ErrorText() = .{},
    hint: [256:0]u8 = @splat(0),
    web: bool = false,
    callback: [8192:0]u8 = @splat(0),

    pub fn begin(self: *TwoFactor, app: *App, ch: api.TwoFactorChallenge) void {
        self.end(app);
        self.challenge = ch;
        self.provider = ch.preferred() orelse .authenticator;
        self.err.clear();
        self.loadHint(app);
    }

    fn loadHint(self: *TwoFactor, app: *App) void {
        self.hint[0] = 0;
        const ch = &(self.challenge orelse return);
        const i = ch.find(.email) orelse return;
        if (tfa.emailHint(app.gpa, ch.data[i])) |h| {
            defer app.gpa.free(h);
            core.store.copyZ(&self.hint, h);
        }
    }

    pub fn emailHint(self: *const TwoFactor) ?[*:0]const u8 {
        return if (self.hint[0] == 0) null else &self.hint;
    }

    pub fn end(self: *TwoFactor, app: *App) void {
        if (self.challenge) |*ch| ch.deinit(app.gpa);
        self.challenge = null;
        if (self.web) c.bwp_web_auth_cancel();
        self.web = false;
        secure.zero(&self.code);
        secure.zero(&self.callback);
        self.err.clear();
    }

    pub fn setError(self: *TwoFactor, m: []const u8) void {
        self.err.set(m);
    }
};

pub const Lock = struct {
    password: [1024:0]u8 = @splat(0),
    err: ErrorText() = .{},
    /// bumped on every lock: the field is a new widget each time, so it
    /// takes the keyboard focus again (CUI focuses a field when it is created)
    epoch: u32 = 0,
    /// the lock closed the item editor with unsaved changes: say so until
    /// the next unlock
    discarded_draft: bool = false,

    pub fn clear(self: *Lock) void {
        secure.zero(&self.password);
        self.err.clear();
    }

    pub fn setError(self: *Lock, m: []const u8) void {
        self.err.set(m);
    }
};

/// A centered card on the window background.
fn centered(ui: x.Ui, width: f32) void {
    x.column(ui, x.o(c.cui_box, .{ .width = x.fill, .height = x.fill, .@"align" = c.CUI_ALIGN_CENTER, .justify = c.CUI_JUSTIFY_CENTER, .pad = 24, .bg = x.background }));
    _ = c.cui_card_begin(ui, &x.o(c.cui_card_opts, .{ .width = x.px(width), .pad = 28, .gap = 14 }));
}
fn centeredEnd(ui: x.Ui) void {
    c.cui_card_end(ui);
    x.end(ui);
}

fn brand(ui: x.Ui, title: [*:0]const u8, sub: ?[*:0]const u8) void {
    x.column(ui, x.o(c.cui_box, .{ .@"align" = c.CUI_ALIGN_CENTER, .gap = 6 }));
    c.cui_icon(ui, c.CUI_ICON_SHIELD, 34, x.accent);
    c.cui_heading(ui, title, 3);
    if (sub) |s| x.text(ui, s, x.o(c.cui_text_opts, .{ .color = x.secondary, .@"align" = c.CUI_TEXT_CENTER }));
    x.end(ui);
}

pub fn loginScreen(app: *App, ui: x.Ui) void {
    const l = &app.login;
    const busy = app.busyWith(.login);
    centered(ui, 400);
    defer centeredEnd(ui);
    brand(ui, "Log in to your vault", null);

    x.caption(ui, "Server");
    _ = x.segmented(ui, "server", &servers, &l.choice);
    if (l.choice == 2) {
        _ = x.input(ui, "url", &l.url, x.o(c.cui_input_opts, .{ .placeholder = "https://vault.example.com", .icon = c.CUI_ICON_SERVER }));
        x.mark(ui, "login.url");
    }
    var submit = false;
    if (x.input(ui, "email", &l.email, x.o(c.cui_input_opts, .{ .label = "Email address", .placeholder = "you@example.com", .icon = c.CUI_ICON_MAIL, .autofocus = l.email[0] == 0 })) & c.CUI_SUBMITTED != 0) submit = true;
    x.mark(ui, "login.email");
    if (x.input(ui, "password", &l.password, x.o(c.cui_input_opts, .{ .label = "Master password", .password = true, .icon = c.CUI_ICON_LOCK, .autofocus = l.email[0] != 0 })) & c.CUI_SUBMITTED != 0) submit = true;
    x.mark(ui, "login.password");
    if (l.err.get()) |e| x.alert(ui, "Login failed", e, c.CUI_TONE_DANGER);
    if (x.hit(ui, "login.submit", x.button(ui, "Log in", x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_PRIMARY, .full_width = true, .loading = busy, .size = c.CUI_SIZE_LG })))) submit = true;
    x.text(ui, "Your master password never leaves this Mac; the server receives a hash derived from it.", x.o(c.cui_text_opts, .{ .size = 11.5, .color = x.muted, .@"align" = c.CUI_TEXT_CENTER }));

    if (submit and !busy) startLogin(app, null);
}

/// First step (two_factor == null) or second step of the password login.
fn startLogin(app: *App, two_factor: ?api.TwoFactorInput) void {
    const l = &app.login;
    const email = std.mem.trim(u8, std.mem.sliceTo(&l.email, 0), " \t\r\n");
    const pw = std.mem.sliceTo(&l.password, 0);
    if (two_factor == null) {
        const url = l.serverUrl();
        if (l.choice == 2 and !std.ascii.startsWithIgnoreCase(url, "https://")) return l.setError("Enter the server address, starting with https://");
        if (email.len == 0) return l.setError("Enter your email address.");
        if (std.mem.indexOfScalar(u8, email, '@') == null) return l.setError("That is not an email address: it needs an @, as in name@example.com.");
        if (pw.len == 0) return l.setError("Enter your master password.");
        core.store.copyZ(&l.server, url);
    }
    l.err.clear();
    app.tf.err.clear();
    var j = Job.init(.login);
    j.server = j.dupe(std.mem.sliceTo(&l.server, 0));
    j.email = j.dupe(email);
    j.password = j.dupe(pw);
    if (two_factor) |t| j.two_factor = .{ .provider = t.provider, .token = j.dupe(t.token), .remember = t.remember };
    _ = app.submit(j);
}

pub fn twoFactorScreen(app: *App, ui: x.Ui) void {
    const t = &app.tf;
    const ch = &(t.challenge orelse {
        app.screen = .login;
        return;
    });
    const busy = app.busyWith(.login) or app.busyWith(.send_email);
    pollBrowser(app);

    centered(ui, 440);
    defer centeredEnd(ui);
    brand(ui, "Two-step login", app.z(t.provider.label()));

    // provider picker (only those this client can do)
    var labels: [8][*:0]const u8 = undefined;
    var provs: [8]api.TwoFactorProvider = undefined;
    var n: usize = 0;
    for (ch.providers[0..ch.count]) |p| if (p.supported()) {
        labels[n] = app.z(p.label());
        provs[n] = p;
        if (p == t.provider) t.choice = @intCast(n);
        n += 1;
    };
    if (n == 0) {
        x.alert(ui, "No supported two-step method", "Enable an authenticator app, email, YubiKey, Duo or a security key for this account in the web vault.", c.CUI_TONE_WARNING);
        if (x.button(ui, "Back", x.o(c.cui_button_opts, .{ .full_width = true }))) cancel(app);
        return;
    }
    if (n > 1) {
        if (x.select(ui, "provider", labels[0..n], &t.choice, x.o(c.cui_select_opts, .{ .label = "Method" }))) {
            t.provider = provs[@intCast(t.choice)];
            t.err.clear();
            secure.zero(&t.code);
        }
    }
    const data = if (ch.find(t.provider)) |i| ch.data[i] else null;

    var submit = false;
    switch (t.provider) {
        .authenticator, .email, .yubikey => {
            const what: [*:0]const u8 = switch (t.provider) {
                .authenticator => "Enter the 6-digit code from your authenticator app.",
                .email => if (t.emailHint()) |h| app.zf("Enter the code sent to {s}.", .{std.mem.span(h)}) else "Enter the code sent to your email.",
                else => "Insert your YubiKey and touch its button.",
            };
            x.text(ui, what, x.o(c.cui_text_opts, .{ .color = x.secondary }));
            if (x.input(ui, "code", &t.code, x.o(c.cui_input_opts, .{ .label = "Verification code", .autofocus = true, .icon = c.CUI_ICON_KEY_ROUND })) & c.CUI_SUBMITTED != 0) submit = true;
            if (t.provider == .email) {
                if (x.button(ui, "Send code again", x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_LINK, .disabled = busy }))) {
                    var j = Job.init(.send_email);
                    j.server = j.dupe(std.mem.sliceTo(&app.login.server, 0));
                    j.email = j.dupe(std.mem.trim(u8, std.mem.sliceTo(&app.login.email, 0), " \t\r\n"));
                    j.password = j.dupe(std.mem.sliceTo(&app.login.password, 0));
                    _ = app.submit(j);
                }
            }
        },
        .webauthn, .duo, .organization_duo => {
            const is_wa = t.provider == .webauthn;
            x.text(ui, if (is_wa)
                "Use a security key or passkey. A browser sheet opens on the web vault's page; follow it, and it returns here."
            else
                "Duo opens in a browser sheet. Approve the login there, and it returns here.", x.o(c.cui_text_opts, .{ .color = x.secondary }));
            if (x.button(ui, if (is_wa) "Use security key or passkey" else "Continue with Duo", x.o(c.cui_button_opts, .{
                .variant = c.CUI_BUTTON_PRIMARY,
                .full_width = true,
                .icon = if (is_wa) c.CUI_ICON_FINGERPRINT else c.CUI_ICON_SHIELD,
                .loading = t.web or busy,
            }))) startBrowser(app, data);
        },
        else => {},
    }
    _ = x.checkbox(ui, "Remember me on this Mac", &t.remember);
    if (t.err.get()) |e| x.alert(ui, "Two-step login failed", e, c.CUI_TONE_DANGER);
    x.row(ui, x.o(c.cui_box, .{ .gap = 8, .width = x.fill }));
    if (x.button(ui, "Cancel", x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_GHOST }))) cancel(app);
    c.cui_spacer(ui);
    const code_kind = t.provider == .authenticator or t.provider == .email or t.provider == .yubikey;
    if (code_kind and x.button(ui, "Continue", x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_PRIMARY, .loading = busy }))) submit = true;
    x.end(ui);

    if (submit and !busy) {
        const code = std.mem.trim(u8, std.mem.sliceTo(&t.code, 0), " \t\r\n");
        if (code.len == 0) return t.setError("Enter the verification code.");
        // authenticator codes are often pasted as "123 456"
        var clean: [128]u8 = undefined;
        var m: usize = 0;
        for (code) |ch_| if (ch_ != ' ') {
            clean[m] = ch_;
            m += 1;
        };
        defer secure.zero(&clean);
        startLogin(app, .{ .provider = t.provider, .token = clean[0..m], .remember = t.remember });
        secure.zero(&t.code);
    }
}

fn cancel(app: *App) void {
    app.tf.end(app);
    app.login.clearSecrets();
    app.screen = .login;
}

fn startBrowser(app: *App, data: ?[]const u8) void {
    const t = &app.tf;
    if (t.web) return;
    const d = data orelse return t.setError("The server sent no data for this method.");
    const url = if (t.provider == .webauthn)
        tfa.webauthnUrl(app.gpa, std.mem.sliceTo(&app.login.server, 0), d) catch return t.setError("Out of memory.")
    else
        (tfa.duoAuthUrl(app.gpa, d) catch null) orelse return t.setError("The server sent no Duo address.");
    defer app.gpa.free(url);
    const zurl = app.z(url);
    // non-ephemeral: Duo's "remember this device" and the security key UI
    // behave as in the system browser
    if (!c.bwp_web_auth_start(zurl, tfa.callback_scheme, false)) return t.setError("Could not open the browser sheet.");
    t.web = true;
    t.err.clear();
}

fn pollBrowser(app: *App) void {
    const t = &app.tf;
    if (!t.web) return;
    const st = c.bwp_web_auth_poll(&t.callback, t.callback.len);
    switch (st) {
        c.BWP_WEB_PENDING, c.BWP_WEB_IDLE => return,
        else => {},
    }
    t.web = false;
    defer secure.zero(&t.callback);
    switch (st) {
        c.BWP_WEB_DONE => {
            const r = tfa.parseCallback(app.gpa, std.mem.sliceTo(&t.callback, 0)) catch return t.setError("The browser returned an unexpected address.");
            switch (r) {
                .token => |tok| {
                    defer secure.free(app.gpa, tok);
                    startLogin(app, .{ .provider = t.provider, .token = tok, .remember = t.remember });
                },
                .failed => |m| {
                    defer app.gpa.free(m);
                    t.setError(m);
                },
            }
        },
        c.BWP_WEB_CANCELED => {},
        else => t.setError(std.mem.sliceTo(&t.callback, 0)),
    }
}

pub fn lockScreen(app: *App, ui: x.Ui) void {
    const k = &app.lock;
    const unlocking = app.busyWith(.unlock);
    const touching = app.busyWith(.touchid_unlock);
    const touch = app.touchid_available and app.touchid_enrolled;
    // a lock or logout still wiping, or a job finishing: wait
    const busy = app.busy();
    centered(ui, 400);
    defer centeredEnd(ui);
    brand(ui, "Your vault is locked", app.zf("{s}\n{s}", .{ std.mem.sliceTo(&app.email, 0), hostOf(std.mem.sliceTo(&app.server, 0)) }));
    var submit = false;
    c.cui_push_id_int(ui, @bitCast(k.epoch));
    if (x.input(ui, "unlock", &k.password, x.o(c.cui_input_opts, .{ .label = "Master password", .password = true, .autofocus = true, .icon = c.CUI_ICON_LOCK })) & c.CUI_SUBMITTED != 0) submit = true;
    c.cui_pop_id(ui);
    if (app.bench_submit) {
        app.bench_submit = false;
        submit = true;
    }
    if (k.err.get()) |e| x.alert(ui, "Unlock failed", e, c.CUI_TONE_DANGER);
    if (k.discarded_draft) {
        x.alert(ui, "Unsaved changes discarded", "The item you were editing had changes that were not saved when the vault locked.", c.CUI_TONE_WARNING);
        x.mark(ui, "lock.discarded");
    }
    if (x.button(ui, "Unlock", x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_PRIMARY, .full_width = true, .size = c.CUI_SIZE_LG, .loading = unlocking, .disabled = busy and !unlocking }))) submit = true;
    var want_touch = false;
    if (touch) {
        if (x.hit(ui, "lock.touchid", x.button(ui, "Unlock with Touch ID", x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_SECONDARY, .full_width = true, .size = c.CUI_SIZE_LG, .icon = c.CUI_ICON_FINGERPRINT, .loading = touching, .disabled = busy and !touching })))) want_touch = true;
        // at launch, ask once by itself (not after a lock: the Mac may be
        // unattended then)
        if (!app.touchid_auto_done and @import("app.zig").touchid_biometry) want_touch = true;
        app.touchid_auto_done = true;
    }
    if (want_touch and !busy) {
        k.err.clear();
        _ = app.submit(Job.init(.touchid_unlock));
    }
    x.row(ui, x.o(c.cui_box, .{ .width = x.fill, .justify = c.CUI_JUSTIFY_CENTER }));
    // it removes this Mac's offline copy: one click by mistake is too easy
    if (x.hit(ui, "lock.logout", x.button(ui, "Log out", x.o(c.cui_button_opts, .{ .variant = c.CUI_BUTTON_LINK, .disabled = busy }))))
        app.confirm.ask(.logout, "", "Log out?", "This Mac's offline copy of the vault and Touch ID unlock are removed. Items stay on the server; you will need your master password and two-step login to log in again.");
    x.end(ui);

    if (submit and !busy) {
        const pw = std.mem.sliceTo(&k.password, 0);
        if (pw.len == 0) return k.setError("Enter your master password.");
        k.err.clear();
        var j = Job.init(.unlock);
        j.password = j.dupe(pw);
        if (app.submit(j)) secure.zero(&k.password);
    }
}

fn hostOf(url: []const u8) []const u8 {
    var s = url;
    if (std.mem.indexOf(u8, s, "://")) |i| s = s[i + 3 ..];
    return std.mem.trimEnd(u8, s, "/");
}
