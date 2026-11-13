//! Bitwarden / Vaultwarden HTTP API.
//!
//! All requests run on a worker thread (the UI never blocks on the network).
//! Bodies and tokens are allocated with the wiping allocator.
const std = @import("std");
const secure = @import("secure.zig");
const crypto = @import("crypto.zig");
const jsonx = @import("jsonx.zig");
const trust = @import("trust.zig");
/// std's client, patched so that macOS judges server certificates.
const HttpClient = @import("zigstd").HttpClient;

pub const client_version = "2026.10.0";
/// Bitwarden device type 7 = macOS desktop.
pub const device_type = "7";

pub const Error = error{
    /// some other transport failure
    Network,
    /// the server address is not https:// (credentials would travel in the clear)
    InsecureServer,
    /// nothing arrived from the server for `Http.timeout_ms`
    Timeout,
    /// the answer kept trickling in past `Http.deadline_ms`
    Deadline,
    /// the answer is larger than `Http.max_response`
    ResponseTooLarge,
    ConnectionRefused,
    UnknownHostName,
    NetworkUnreachable,
    HostUnreachable,
    ConnectionTimedOut,
    ConnectionResetByPeer,
    /// the TLS handshake failed (not a certificate rejection)
    TlsInitializationFailed,
    /// macOS did not trust the server's certificate (trust.lastFailure()).
    CertificateNotTrusted,
    Http,
    BadResponse,
    Unauthorized,
    OutOfMemory,
};

pub const Env = struct {
    api: []const u8,
    identity: []const u8,

    /// "https://vault.example" -> api/identity URLs. The two Bitwarden clouds
    /// use separate hosts.
    pub fn fromBase(gpa: std.mem.Allocator, base_in: []const u8) !Env {
        const base = std.mem.trimEnd(u8, std.mem.trim(u8, base_in, " \t\r\n"), "/");
        if (std.ascii.eqlIgnoreCase(base, "https://vault.bitwarden.com") or base.len == 0)
            return .{ .api = try gpa.dupe(u8, "https://api.bitwarden.com"), .identity = try gpa.dupe(u8, "https://identity.bitwarden.com") };
        if (std.ascii.eqlIgnoreCase(base, "https://vault.bitwarden.eu"))
            return .{ .api = try gpa.dupe(u8, "https://api.bitwarden.eu"), .identity = try gpa.dupe(u8, "https://identity.bitwarden.eu") };
        return .{
            .api = try std.fmt.allocPrint(gpa, "{s}/api", .{base}),
            .identity = try std.fmt.allocPrint(gpa, "{s}/identity", .{base}),
        };
    }

    pub fn deinit(self: *Env, gpa: std.mem.Allocator) void {
        gpa.free(self.api);
        gpa.free(self.identity);
    }
};

pub const Response = struct {
    status: u16,
    body: []u8,

    pub fn deinit(self: *Response, gpa: std.mem.Allocator) void {
        secure.free(gpa, self.body);
    }

    pub fn ok(self: *const Response) bool {
        return self.status >= 200 and self.status < 300;
    }
};

pub const Http = struct {
    client: HttpClient,
    gpa: std.mem.Allocator,
    /// Give up on a request when nothing arrives from the server for this
    /// long (connect, TLS handshake, waiting for and reading the response).
    /// An inactivity limit: a big sync that keeps arriving is not cut off
    /// by it, only by `deadline_ms`.
    timeout_ms: u32 = default_timeout_ms,
    /// Give up on a request that has not finished after this long, however
    /// steadily it trickles (0: no deadline).
    deadline_ms: u32 = default_deadline_ms,
    /// The largest answer accepted, in bytes.
    max_response: usize = default_max_response,
    /// Tests only: allow http:// (to a local fake server).
    allow_plaintext: bool = false,

    pub const default_timeout_ms = 30_000;
    pub const default_deadline_ms = 300_000;
    pub const default_max_response = 256 << 20;

    pub fn init(gpa: std.mem.Allocator, io: std.Io) Http {
        return .{ .client = newClient(gpa, io), .gpa = gpa };
    }

    fn newClient(gpa: std.mem.Allocator, io: std.Io) HttpClient {
        return .{ .allocator = gpa, .io = io, .verify_chain = trust.verify };
    }

    pub fn deinit(self: *Http) void {
        self.client.deinit();
    }

    /// Close every pooled connection. Kept-alive connections hold their
    /// last request (Authorization header, refresh-token form) and TLS
    /// buffers; freeing them through the wiping allocator clears those.
    pub fn reset(self: *Http) void {
        const io = self.client.io;
        self.client.deinit();
        self.client = newClient(self.gpa, io);
    }

    pub fn send(
        self: *Http,
        method: std.http.Method,
        url: []const u8,
        bearer: ?[]const u8,
        content_type: ?[]const u8,
        body: ?[]const u8,
        extra: []const std.http.Header,
    ) Error!Response {
        var aw: std.Io.Writer.Allocating = .init(self.gpa);
        errdefer {
            secure.zero(aw.written());
            aw.deinit();
        }
        var auth_buf: [4096]u8 = undefined;
        defer secure.zero(&auth_buf);
        const auth: HttpClient.Request.Headers.Value = if (bearer) |t|
            .{ .override = std.fmt.bufPrint(&auth_buf, "Bearer {s}", .{t}) catch return error.BadResponse }
        else
            .omit;
        var headers_buf: [8]std.http.Header = undefined;
        var nh: usize = 0;
        headers_buf[nh] = .{ .name = "Bitwarden-Client-Name", .value = "desktop" };
        nh += 1;
        headers_buf[nh] = .{ .name = "Bitwarden-Client-Version", .value = client_version };
        nh += 1;
        headers_buf[nh] = .{ .name = "Device-Type", .value = device_type };
        nh += 1;
        headers_buf[nh] = .{ .name = "Accept", .value = "application/json" };
        nh += 1;
        for (extra) |h| {
            if (nh == headers_buf.len) break;
            headers_buf[nh] = h;
            nh += 1;
        }
        if (!self.allow_plaintext) try requireHttps(url);
        var task: FetchTask = .{
            .client = &self.client,
            .options = .{
                .location = .{ .url = url },
                .method = method,
                .payload = body,
                .keep_alive = true,
                .headers = .{
                    .authorization = auth,
                    .user_agent = .{ .override = "BitwardenCUI/" ++ client_version },
                    .content_type = if (content_type) |ct| .{ .override = ct } else .default,
                },
                .extra_headers = headers_buf[0..nh],
                .response_writer = undefined,
            },
            .sink = &aw.writer,
            .last_progress = .init(nowMs(self.client.io)),
            .max_response = self.max_response,
        };
        const res = task.run(self.timeout_ms, self.deadline_ms) catch |e| {
            if (e == error.Timeout) timed_out_after_ms = self.timeout_ms;
            if (e == error.Deadline) timed_out_after_ms = self.deadline_ms;
            trust.adopt(&task.trust);
            // a connection that timed out or failed may be half-used: drop the pool
            self.reset();
            if (trust.wasRejected()) return error.CertificateNotTrusted;
            return transportError(e);
        };
        const out = aw.toOwnedSlice() catch return error.OutOfMemory;
        return .{ .status = @intFromEnum(res.status), .body = out };
    }
};

/// The inactivity limit of the last request that timed out on this thread.
threadlocal var timed_out_after_ms: u32 = Http.default_timeout_ms;

pub fn lastTimeoutMs() u32 {
    return timed_out_after_ms;
}

fn nowMs(io: std.Io) i64 {
    return std.Io.Clock.awake.now(io).toMilliseconds();
}

/// One request, run as its own task so a watchdog can cancel it when the
/// server goes quiet (std's connect has no timeout of its own). Response
/// bytes pass through `progress`, which records when the last ones came.
const FetchTask = struct {
    client: *HttpClient,
    options: HttpClient.FetchOptions,
    sink: *std.Io.Writer,
    last_progress: std.atomic.Value(i64),
    done: std.atomic.Value(bool) = .init(false),
    max_response: usize,
    received: usize = 0,
    too_large: bool = false,
    trust: trust.Snapshot = .{},
    progress_buf: [4096]u8 = undefined,
    progress: std.Io.Writer = undefined,

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *FetchTask = @alignCast(@fieldParentPtr("progress", w));
        // what the buffer holds goes first
        var len: usize = w.end;
        for (data[0 .. data.len - 1]) |d| len += d.len;
        len += data[data.len - 1].len * splat;
        if (self.received + len > self.max_response) {
            self.too_large = true;
            return error.WriteFailed;
        }
        try self.sink.writeAll(w.buffered());
        const n = try self.sink.writeSplat(data, splat);
        @atomicStore(usize, &self.received, self.received + w.end + n, .monotonic);
        @atomicStore(usize, &w.end, 0, .monotonic);
        self.last_progress.store(nowMs(self.client.io), .monotonic);
        return n;
    }

    /// Body bytes so far, the ones still in the buffer included (the
    /// watchdog's view: the fetch thread fills the buffer without a call).
    fn bytesSeen(self: *FetchTask) usize {
        return @atomicLoad(usize, &self.received, .monotonic) + @atomicLoad(usize, &self.progress.end, .monotonic);
    }

    fn body(self: *FetchTask) HttpClient.FetchError!HttpClient.FetchResult {
        defer self.done.store(true, .release);
        // TLS state and request headers pass through this thread's stack
        defer secure.scrubStack(64 * 1024);
        trust.clear();
        defer secure.zero(&self.progress_buf);
        var o = self.options;
        o.response_writer = &self.progress;
        var r = self.client.fetch(o);
        if (r) |_| {
            self.progress.flush() catch |e| {
                r = e;
            };
        } else |_| {}
        self.trust = trust.snapshot();
        return r;
    }

    fn run(self: *FetchTask, timeout_ms: u32, deadline_ms: u32) (HttpClient.FetchError || error{ Timeout, Deadline, ResponseTooLarge })!HttpClient.FetchResult {
        const io = self.client.io;
        // set up before the fetch thread starts: the watchdog reads it
        self.progress = .{ .vtable = &.{ .drain = drain }, .buffer = &self.progress_buf };
        if (timeout_ms == 0 and deadline_ms == 0) return self.checked(self.body());
        const start = nowMs(io);
        var fut = io.concurrent(body, .{self}) catch return self.checked(self.body());
        var seen: usize = 0;
        while (!self.done.load(.acquire)) {
            const now = nowMs(io);
            const b = self.bytesSeen();
            if (b != seen) {
                seen = b;
                self.last_progress.store(now, .monotonic);
            }
            const silent = timeout_ms > 0 and now - self.last_progress.load(.monotonic) > timeout_ms;
            const late = deadline_ms > 0 and now - start > deadline_ms;
            if (silent or late) {
                const r = fut.cancel(io);
                // finished just before the cancel landed: keep the answer;
                // otherwise whatever the cancel surfaced as (Canceled,
                // ReadFailed…), the cause is the silence or the deadline
                if (r) |ok| return ok else |_| return if (silent) error.Timeout else error.Deadline;
            }
            io.sleep(.fromMilliseconds(20), .awake) catch {};
        }
        return self.checked(fut.await(io));
    }

    fn checked(self: *FetchTask, r: HttpClient.FetchError!HttpClient.FetchResult) (HttpClient.FetchError || error{ResponseTooLarge})!HttpClient.FetchResult {
        if (self.too_large) return error.ResponseTooLarge;
        return r;
    }
};

/// The cause of a failed request, as one of `Error`.
fn transportError(e: anyerror) Error {
    const kept = [_][]const u8{ "Timeout", "Deadline", "ResponseTooLarge", "ConnectionRefused", "UnknownHostName", "NetworkUnreachable", "HostUnreachable", "ConnectionTimedOut", "ConnectionResetByPeer", "TlsInitializationFailed", "OutOfMemory" };
    inline for (kept) |name| if (e == @field(anyerror, name)) return @field(Error, name);
    if (e == error.NameServerFailure or e == error.TemporaryNameServerFailure) return error.UnknownHostName;
    if (e == error.NetworkDown) return error.NetworkUnreachable;
    return error.Network;
}

/// The server a login names: given, and https. (An empty one used to mean
/// bitwarden.com: a script with an unset variable would log in there.)
pub fn requireServer(url_in: []const u8) error{ NoServer, InsecureServer }!void {
    if (std.mem.trim(u8, url_in, " \t\r\n").len == 0) return error.NoServer;
    return requireHttps(url_in);
}

/// Vault traffic carries password-equivalent values (the master password
/// hash, refresh tokens): only https:// is allowed. "" passes (a saved
/// account from before `requireServer`: bitwarden.com).
pub fn requireHttps(url_in: []const u8) error{InsecureServer}!void {
    const url = std.mem.trim(u8, url_in, " \t\r\n");
    if (url.len == 0) return;
    if (!std.ascii.startsWithIgnoreCase(url, "https://")) return error.InsecureServer;
}

/// Append `s` form-urlencoded (RFC 3986 unreserved kept, space as %20).
fn formEscape(w: *std.ArrayList(u8), gpa: std.mem.Allocator, s: []const u8) !void {
    for (s) |c| {
        if (std.ascii.isAlphanumeric(c) or c == '-' or c == '.' or c == '_' or c == '~') {
            try w.append(gpa, c);
        } else {
            const hex = "0123456789ABCDEF";
            try w.appendSlice(gpa, &.{ '%', hex[c >> 4], hex[c & 15] });
        }
    }
}

const Form = struct {
    buf: std.ArrayList(u8) = .empty,
    gpa: std.mem.Allocator,

    fn add(self: *Form, k: []const u8, v: []const u8) !void {
        if (self.buf.items.len > 0) try self.buf.append(self.gpa, '&');
        try formEscape(&self.buf, self.gpa, k);
        try self.buf.append(self.gpa, '=');
        try formEscape(&self.buf, self.gpa, v);
    }

    fn deinit(self: *Form) void {
        secure.zero(self.buf.items);
        self.buf.deinit(self.gpa);
    }
};

/// The message of the last refused request on this thread (for the UI).
threadlocal var err_buf: [512]u8 = @splat(0);
threadlocal var err_len: usize = 0;

pub fn lastErrorMessage() []const u8 {
    return err_buf[0..err_len];
}

pub fn clearErrorMessage() void {
    err_len = 0;
}

/// Remember the server's message for a refused request; error.Http.
pub fn recordRefusal(gpa: std.mem.Allocator, res: *const Response) error{Http} {
    const m = errorMessage(gpa, res.body, res.status);
    defer gpa.free(m);
    const n = @min(m.len, err_buf.len);
    @memcpy(err_buf[0..n], m[0..n]);
    err_len = n;
    return error.Http;
}

/// Pull a human-readable error message out of an error response.
pub fn errorMessage(gpa: std.mem.Allocator, body: []const u8, status: u16) []u8 {
    const fallback = std.fmt.allocPrint(gpa, "Server returned HTTP {d}", .{status}) catch return &.{};
    const p = std.json.parseFromSlice(std.json.Value, gpa, body, .{}) catch return fallback;
    defer p.deinit();
    const v = p.value;
    const msg = blk: {
        if (jsonx.object(v, "ErrorModel")) |em| if (jsonx.strNonEmpty(em, "Message")) |m| break :blk m;
        if (jsonx.strNonEmpty(v, "message")) |m| break :blk m;
        if (jsonx.strNonEmpty(v, "error_description")) |m| break :blk m;
        if (jsonx.strNonEmpty(v, "error")) |m| break :blk m;
        return fallback;
    };
    const out = gpa.dupe(u8, msg) catch return fallback;
    gpa.free(fallback);
    return out;
}

pub const Prelogin = struct { kdf: crypto.Kdf };

pub fn prelogin(http: *Http, env: *const Env, email: []const u8) !Prelogin {
    const gpa = http.gpa;
    const url = try std.fmt.allocPrint(gpa, "{s}/accounts/prelogin", .{env.identity});
    defer gpa.free(url);
    const body = try std.json.Stringify.valueAlloc(gpa, .{ .email = email }, .{});
    defer gpa.free(body);
    var res = try http.send(.POST, url, null, "application/json", body, &.{});
    defer res.deinit(gpa);
    if (!res.ok()) return recordRefusal(gpa, &res);
    const p = std.json.parseFromSlice(std.json.Value, gpa, res.body, .{}) catch return error.BadResponse;
    defer p.deinit();
    const v = p.value;
    const kdf = try crypto.Kdf.fromServer(
        jsonx.int(v, "kdf") orelse 0,
        jsonx.int(v, "kdfIterations"),
        jsonx.int(v, "kdfMemory"),
        jsonx.int(v, "kdfParallelism"),
    );
    return .{ .kdf = kdf };
}

pub const TwoFactorProvider = enum(u8) {
    authenticator = 0,
    email = 1,
    duo = 2,
    yubikey = 3,
    u2f = 4,
    remember = 5,
    organization_duo = 6,
    webauthn = 7,
    _,

    /// Code providers are typed in; webauthn and duo go through the web
    /// vault's connector pages in a browser session (see twofactor.zig).
    /// Legacy U2F (4) was retired by Bitwarden in favour of WebAuthn.
    pub fn supported(self: TwoFactorProvider) bool {
        return switch (self) {
            .authenticator, .email, .yubikey, .webauthn, .duo, .organization_duo => true,
            else => false,
        };
    }

    pub fn label(self: TwoFactorProvider) []const u8 {
        return switch (self) {
            .authenticator => "Authenticator app",
            .email => "Email",
            .duo => "Duo",
            .yubikey => "YubiKey OTP",
            .u2f => "FIDO U2F",
            .organization_duo => "Duo (organization)",
            .webauthn => "Passkey / FIDO2",
            else => "Unknown",
        };
    }
};

pub const Tokens = struct {
    access_token: []u8,
    refresh_token: []u8,
    expires_in: i64,
    /// Present on a password login: the protected user key, private key, KDF.
    key: ?[]u8 = null,
    private_key: ?[]u8 = null,
    kdf: ?crypto.Kdf = null,
    /// "Remember me" 2FA token, if one was issued.
    two_factor_token: ?[]u8 = null,

    pub fn deinit(self: *Tokens, gpa: std.mem.Allocator) void {
        secure.free(gpa, self.access_token);
        secure.free(gpa, self.refresh_token);
        if (self.key) |k| secure.free(gpa, k);
        if (self.private_key) |k| secure.free(gpa, k);
        if (self.two_factor_token) |k| secure.free(gpa, k);
        self.* = undefined;
    }
};

/// The second step the server asks for: the enabled providers and, for
/// each, the provider's parameters as raw JSON (WebAuthn challenge, Duo
/// AuthUrl, masked email address).
pub const TwoFactorChallenge = struct {
    providers: [8]TwoFactorProvider = undefined,
    data: [8]?[]u8 = @splat(null),
    count: u8 = 0,

    pub fn deinit(self: *TwoFactorChallenge, gpa: std.mem.Allocator) void {
        for (self.data[0..self.count]) |d| if (d) |x| gpa.free(x);
        self.count = 0;
    }

    pub fn find(self: *const TwoFactorChallenge, p: TwoFactorProvider) ?usize {
        for (self.providers[0..self.count], 0..) |q, i| if (q == p) return i;
        return null;
    }

    /// The provider to offer first: the official clients' priority order.
    pub fn preferred(self: *const TwoFactorChallenge) ?TwoFactorProvider {
        const order = [_]TwoFactorProvider{ .webauthn, .organization_duo, .duo, .yubikey, .authenticator, .email };
        for (order) |p| if (self.find(p) != null) return p;
        return null;
    }
};

pub const LoginResult = union(enum) {
    ok: Tokens,
    two_factor: TwoFactorChallenge,
    failed: []u8, // message, owned

    pub fn deinit(self: *LoginResult, gpa: std.mem.Allocator) void {
        switch (self.*) {
            .ok => |*t| t.deinit(gpa),
            .failed => |m| gpa.free(m),
            .two_factor => |*c| c.deinit(gpa),
        }
    }
};

pub const TwoFactorInput = struct {
    provider: TwoFactorProvider,
    token: []const u8,
    remember: bool,
};

fn parseTokens(gpa: std.mem.Allocator, v: std.json.Value) !Tokens {
    const at = jsonx.str(v, "access_token") orelse return error.BadResponse;
    const rt = jsonx.str(v, "refresh_token") orelse return error.BadResponse;
    var t: Tokens = .{
        .access_token = try gpa.dupe(u8, at),
        .refresh_token = try gpa.dupe(u8, rt),
        .expires_in = jsonx.int(v, "expires_in") orelse 3600,
    };
    errdefer t.deinit(gpa);
    if (jsonx.strNonEmpty(v, "Key")) |k| t.key = try gpa.dupe(u8, k);
    if (jsonx.strNonEmpty(v, "PrivateKey")) |k| t.private_key = try gpa.dupe(u8, k);
    if (jsonx.strNonEmpty(v, "TwoFactorToken")) |k| t.two_factor_token = try gpa.dupe(u8, k);
    if (jsonx.int(v, "Kdf")) |kt| {
        t.kdf = crypto.Kdf.fromServer(kt, jsonx.int(v, "KdfIterations"), jsonx.int(v, "KdfMemory"), jsonx.int(v, "KdfParallelism")) catch null;
    }
    return t;
}

/// base64url without padding, as the Auth-Email header wants it.
fn b64url(buf: []u8, s: []const u8) []const u8 {
    return std.base64.url_safe_no_pad.Encoder.encode(buf, s);
}

/// Password grant. `hash_b64` is base64(masterPasswordHash).
pub fn login(
    http: *Http,
    env: *const Env,
    email: []const u8,
    hash_b64: []const u8,
    device_id: []const u8,
    two_factor: ?TwoFactorInput,
    remembered_2fa_token: ?[]const u8,
) !LoginResult {
    const gpa = http.gpa;
    var f: Form = .{ .gpa = gpa };
    defer f.deinit();
    try f.add("grant_type", "password");
    try f.add("username", email);
    try f.add("password", hash_b64);
    try f.add("scope", "api offline_access");
    try f.add("client_id", "desktop");
    try f.add("deviceType", device_type);
    try f.add("deviceIdentifier", device_id);
    try f.add("deviceName", "macos");
    if (two_factor) |tf| {
        var nb: [4]u8 = undefined;
        try f.add("twoFactorToken", tf.token);
        try f.add("twoFactorProvider", std.fmt.bufPrint(&nb, "{d}", .{@intFromEnum(tf.provider)}) catch unreachable);
        try f.add("twoFactorRemember", if (tf.remember) "1" else "0");
    } else if (remembered_2fa_token) |rt| {
        try f.add("twoFactorToken", rt);
        try f.add("twoFactorProvider", "5");
        try f.add("twoFactorRemember", "0");
    }
    const url = try std.fmt.allocPrint(gpa, "{s}/connect/token", .{env.identity});
    defer gpa.free(url);
    var eb: [512]u8 = undefined;
    const auth_email = b64url(&eb, email);
    var res = try http.send(.POST, url, null, "application/x-www-form-urlencoded; charset=utf-8", f.buf.items, &.{
        .{ .name = "Auth-Email", .value = auth_email },
    });
    defer res.deinit(gpa);

    const p = std.json.parseFromSlice(std.json.Value, gpa, res.body, .{}) catch {
        return .{ .failed = errorMessage(gpa, res.body, res.status) };
    };
    defer p.deinit();
    if (res.ok()) return .{ .ok = try parseTokens(gpa, p.value) };

    // 2FA required: TwoFactorProviders2 is an object keyed by provider number
    if (jsonx.object(p.value, "TwoFactorProviders2")) |prov| {
        var ch: TwoFactorChallenge = .{};
        errdefer ch.deinit(gpa);
        var it = prov.object.iterator();
        while (it.next()) |e| {
            const n = std.fmt.parseInt(u8, e.key_ptr.*, 10) catch continue;
            if (ch.count == ch.providers.len) break;
            ch.providers[ch.count] = @enumFromInt(n);
            ch.data[ch.count] = if (e.value_ptr.* == .null) null else try std.json.Stringify.valueAlloc(gpa, e.value_ptr.*, .{});
            ch.count += 1;
        }
        if (ch.count > 0) return .{ .two_factor = ch };
    }
    return .{ .failed = errorMessage(gpa, res.body, res.status) };
}

pub fn refresh(http: *Http, env: *const Env, refresh_token: []const u8) !Tokens {
    const gpa = http.gpa;
    var f: Form = .{ .gpa = gpa };
    defer f.deinit();
    try f.add("grant_type", "refresh_token");
    try f.add("client_id", "desktop");
    try f.add("refresh_token", refresh_token);
    const url = try std.fmt.allocPrint(gpa, "{s}/connect/token", .{env.identity});
    defer gpa.free(url);
    var res = try http.send(.POST, url, null, "application/x-www-form-urlencoded; charset=utf-8", f.buf.items, &.{});
    defer res.deinit(gpa);
    // the session is over when the server refuses the grant; any other 400
    // (a proxy's page, a malformed request) is an error, not a logout
    if (res.status == 401 or (res.status == 400 and refusedGrant(gpa, res.body))) return error.Unauthorized;
    if (!res.ok()) return recordRefusal(gpa, &res);
    const p = std.json.parseFromSlice(std.json.Value, gpa, res.body, .{}) catch return error.BadResponse;
    defer p.deinit();
    return parseTokens(gpa, p.value);
}

/// An OAuth error answer saying the refresh token is no longer valid.
fn refusedGrant(gpa: std.mem.Allocator, body: []const u8) bool {
    const p = std.json.parseFromSlice(std.json.Value, gpa, body, .{}) catch return false;
    defer p.deinit();
    const e = jsonx.str(p.value, "error") orelse return false;
    return std.mem.eql(u8, e, "invalid_grant");
}

/// Ask the server to email a 2FA code.
pub fn sendEmailCode(http: *Http, env: *const Env, email: []const u8, hash_b64: []const u8, device_id: []const u8) !void {
    const gpa = http.gpa;
    const url = try std.fmt.allocPrint(gpa, "{s}/two-factor/send-email-login", .{env.api});
    defer gpa.free(url);
    const body = try std.json.Stringify.valueAlloc(gpa, .{
        .email = email,
        .masterPasswordHash = hash_b64,
        .deviceIdentifier = device_id,
    }, .{});
    defer secure.free(gpa, body);
    var res = try http.send(.POST, url, null, "application/json", body, &.{});
    defer res.deinit(gpa);
    if (!res.ok()) return recordRefusal(gpa, &res);
}

/// An authenticated call against the API host. `path` starts with '/'.
pub fn call(
    http: *Http,
    env: *const Env,
    access_token: []const u8,
    method: std.http.Method,
    path: []const u8,
    body: ?[]const u8,
) !Response {
    const gpa = http.gpa;
    const url = try std.fmt.allocPrint(gpa, "{s}{s}", .{ env.api, path });
    defer gpa.free(url);
    const res = try http.send(method, url, access_token, if (body != null) "application/json; charset=utf-8" else null, body, &.{});
    if (res.status == 401) {
        var r = res;
        r.deinit(gpa);
        return error.Unauthorized;
    }
    return res;
}

/// Extract the user id ("sub") from a JWT access token without verifying it
/// (it only names our local storage directory).
pub fn jwtSubject(gpa: std.mem.Allocator, token: []const u8) ?[]u8 {
    var it = std.mem.splitScalar(u8, token, '.');
    _ = it.next() orelse return null;
    const payload = it.next() orelse return null;
    const dec = std.base64.url_safe_no_pad.Decoder;
    const n = dec.calcSizeForSlice(payload) catch return null;
    const buf = gpa.alloc(u8, n) catch return null;
    defer gpa.free(buf);
    dec.decode(buf, payload) catch return null;
    const p = std.json.parseFromSlice(std.json.Value, gpa, buf, .{}) catch return null;
    defer p.deinit();
    const sub = jsonx.str(p.value, "sub") orelse return null;
    return gpa.dupe(u8, sub) catch null;
}

test "env from base" {
    var e = try Env.fromBase(std.testing.allocator, " https://vault.example/ ");
    defer e.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("https://vault.example/api", e.api);
    try std.testing.expectEqualStrings("https://vault.example/identity", e.identity);
}

test "error message extraction" {
    const gpa = std.testing.allocator;
    const m = errorMessage(gpa, "{\"ErrorModel\":{\"Message\":\"Username or password is incorrect.\"}}", 400);
    defer gpa.free(m);
    try std.testing.expectEqualStrings("Username or password is incorrect.", m);
    const m2 = errorMessage(gpa, "<html>", 502);
    defer gpa.free(m2);
    try std.testing.expectEqualStrings("Server returned HTTP 502", m2);
}

