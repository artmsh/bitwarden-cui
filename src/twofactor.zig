//! Browser-based second steps: WebAuthn (security keys and passkeys) and
//! Duo Universal Prompt.
//!
//! Both use the web vault's own connector pages, exactly as the official
//! mobile and desktop clients do, and both end with a navigation to a
//! `bitwarden://` URL. The GUI runs them in an ASWebAuthenticationSession
//! with callback scheme "bitwarden", which catches that navigation inside
//! the session (it never reaches LaunchServices, so it does not collide with
//! the official app's registration of the scheme).
//!
//! WebAuthn (provider 7):
//!   open  {vault}/webauthn-mobile-connector.html?data=<b64(json)>&v=2
//!         json = {"data": <provider 7 challenge as a JSON string>,
//!                 "headerText", "btnText", "btnReturnText", "mobile": true}
//!   back  bitwarden://webauthn-callback?data=<assertion JSON>   (or ?error=)
//!   token the assertion JSON, verbatim
//!
//! Duo (providers 2 and 6):
//!   open  the provider's AuthUrl (Duo Universal Prompt)
//!   Duo -> {vault}/duo-redirect-connector.html?client=desktop
//!   back  bitwarden://duo-callback?code=<code>&state=<state>
//!   token "<code>|<state>"
const std = @import("std");
const jsonx = @import("jsonx.zig");

pub const callback_scheme = "bitwarden";

/// The web vault for a server base URL ("" or the US cloud -> vault.bitwarden.com).
pub fn webVaultBase(server: []const u8) []const u8 {
    const s = std.mem.trimEnd(u8, std.mem.trim(u8, server, " \t\r\n"), "/");
    if (s.len == 0) return "https://vault.bitwarden.com";
    return s;
}

fn uriComponent(w: *std.ArrayList(u8), gpa: std.mem.Allocator, s: []const u8) !void {
    // encodeURIComponent: keep A-Z a-z 0-9 - _ . ! ~ * ' ( )
    for (s) |c| {
        if (std.ascii.isAlphanumeric(c) or std.mem.indexOfScalar(u8, "-_.!~*'()", c) != null) {
            try w.append(gpa, c);
        } else {
            const hex = "0123456789ABCDEF";
            try w.appendSlice(gpa, &.{ '%', hex[c >> 4], hex[c & 15] });
        }
    }
}

/// URL of the WebAuthn connector for a provider-7 challenge (raw JSON).
pub fn webauthnUrl(gpa: std.mem.Allocator, server: []const u8, challenge_json: []const u8) ![]u8 {
    const payload = try std.json.Stringify.valueAlloc(gpa, .{
        .data = challenge_json,
        .headerText = "Use your security key or passkey",
        .btnText = "Continue",
        .btnReturnText = "Return to BitwardenCUI",
        .mobile = true,
    }, .{});
    defer gpa.free(payload);
    const b64 = std.base64.standard.Encoder;
    const enc = try gpa.alloc(u8, b64.calcSize(payload.len));
    defer gpa.free(enc);
    _ = b64.encode(enc, payload);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.appendSlice(gpa, webVaultBase(server));
    try out.appendSlice(gpa, "/webauthn-mobile-connector.html?data=");
    try uriComponent(&out, gpa, enc);
    try out.appendSlice(gpa, "&v=2");
    return out.toOwnedSlice(gpa);
}

/// AuthUrl of a Duo provider (2 or 6), from its raw provider JSON.
pub fn duoAuthUrl(gpa: std.mem.Allocator, provider_json: []const u8) !?[]u8 {
    const p = std.json.parseFromSlice(std.json.Value, gpa, provider_json, .{}) catch return null;
    defer p.deinit();
    const u = jsonx.strNonEmpty(p.value, "AuthUrl") orelse return null;
    if (!std.ascii.startsWithIgnoreCase(u, "https://")) return null;
    return try gpa.dupe(u8, u);
}

/// The masked address an email code goes to ("Email" in provider 1's data).
pub fn emailHint(gpa: std.mem.Allocator, provider_json: ?[]const u8) ?[]u8 {
    const j = provider_json orelse return null;
    const p = std.json.parseFromSlice(std.json.Value, gpa, j, .{}) catch return null;
    defer p.deinit();
    const e = jsonx.strNonEmpty(p.value, "Email") orelse return null;
    return gpa.dupe(u8, e) catch null;
}

/// Value of query parameter `name`, percent-decoded ('+' stays '+', as the
/// connector writes values with encodeURIComponent).
fn queryParam(gpa: std.mem.Allocator, url: []const u8, name: []const u8) !?[]u8 {
    const q = std.mem.indexOfScalar(u8, url, '?') orelse return null;
    var it = std.mem.splitScalar(u8, url[q + 1 ..], '&');
    while (it.next()) |pair| {
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        if (!std.mem.eql(u8, pair[0..eq], name)) continue;
        const raw = pair[eq + 1 ..];
        var out = try gpa.alloc(u8, raw.len);
        var n: usize = 0;
        var i: usize = 0;
        while (i < raw.len) : (i += 1) {
            if (raw[i] == '%' and i + 2 < raw.len) {
                out[n] = std.fmt.parseInt(u8, raw[i + 1 .. i + 3], 16) catch {
                    gpa.free(out);
                    return error.BadCallback;
                };
                i += 2;
            } else out[n] = raw[i];
            n += 1;
        }
        if (gpa.resize(out, n)) return out[0..n];
        const exact = try gpa.dupe(u8, out[0..n]);
        gpa.free(out);
        return exact;
    }
    return null;
}

pub const Callback = union(enum) {
    /// 2FA token to send as twoFactorToken (owned)
    token: []u8,
    /// error reported by the connector (owned)
    failed: []u8,
};

/// Turn the `bitwarden://…` URL the browser session ended on into a token.
pub fn parseCallback(gpa: std.mem.Allocator, url: []const u8) !Callback {
    const wa = callback_scheme ++ "://webauthn-callback";
    const duo = callback_scheme ++ "://duo-callback";
    if (std.ascii.startsWithIgnoreCase(url, wa)) {
        if (try queryParam(gpa, url, "error")) |e| {
            if (std.mem.trim(u8, e, " \t\r\n").len > 0) return .{ .failed = e };
            gpa.free(e);
            return .{ .failed = try gpa.dupe(u8, "the security key step was cancelled or failed without a reason") };
        }
        const data = (try queryParam(gpa, url, "data")) orelse return error.BadCallback;
        errdefer gpa.free(data);
        // must be the assertion JSON the connector produced
        const p = std.json.parseFromSlice(std.json.Value, gpa, data, .{}) catch return error.BadCallback;
        defer p.deinit();
        if (jsonx.object(p.value, "response") == null or jsonx.str(p.value, "id") == null) return error.BadCallback;
        return .{ .token = data };
    }
    if (std.ascii.startsWithIgnoreCase(url, duo)) {
        const code = (try queryParam(gpa, url, "code")) orelse return error.BadCallback;
        defer gpa.free(code);
        const state = (try queryParam(gpa, url, "state")) orelse return error.BadCallback;
        defer gpa.free(state);
        // the server splits the token on '|': exactly one may appear
        if (code.len == 0 or state.len == 0 or
            std.mem.indexOfScalar(u8, code, '|') != null or
            std.mem.indexOfScalar(u8, state, '|') != null) return error.BadCallback;
        return .{ .token = try std.fmt.allocPrint(gpa, "{s}|{s}", .{ code, state }) };
    }
    return error.BadCallback;
}

const testing = std.testing;

test "webauthn connector url round trip" {
    const gpa = testing.allocator;
    const ch = "{\"challenge\":\"a+b/c==\",\"rpId\":\"vault.example\",\"allowCredentials\":[]}";
    const url = try webauthnUrl(gpa, "https://vault.example/", ch);
    defer gpa.free(url);
    try testing.expect(std.mem.startsWith(u8, url, "https://vault.example/webauthn-mobile-connector.html?data="));
    try testing.expect(std.mem.endsWith(u8, url, "&v=2"));
    // decode as the connector does: param -> decodeURIComponent -> atob -> JSON
    const enc = (try queryParam(gpa, url, "data")).?;
    defer gpa.free(enc);
    const dec = std.base64.standard.Decoder;
    const raw = try gpa.alloc(u8, try dec.calcSizeForSlice(enc));
    defer gpa.free(raw);
    try dec.decode(raw, enc);
    const p = try std.json.parseFromSlice(std.json.Value, gpa, raw, .{});
    defer p.deinit();
    try testing.expectEqualStrings(ch, jsonx.str(p.value, "data").?);
    try testing.expect(jsonx.boolean(p.value, "mobile").?);
}

test "callbacks" {
    const gpa = testing.allocator;
    const a = "{\"id\":\"x\",\"rawId\":\"x\",\"type\":\"public-key\",\"response\":{\"signature\":\"s\"}}";
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(gpa);
    try buf.appendSlice(gpa, "bitwarden://webauthn-callback?data=");
    try uriComponent(&buf, gpa, a);
    const r = try parseCallback(gpa, buf.items);
    try testing.expectEqualStrings(a, r.token);
    gpa.free(r.token);

    const e = try parseCallback(gpa, "bitwarden://webauthn-callback?error=NotAllowedError%3A%20timed%20out");
    try testing.expectEqualStrings("NotAllowedError: timed out", e.failed);
    gpa.free(e.failed);

    const d = try parseCallback(gpa, "bitwarden://duo-callback?code=abc%2Bdef&state=st8");
    try testing.expectEqualStrings("abc+def|st8", d.token);
    gpa.free(d.token);

    try testing.expectError(error.BadCallback, parseCallback(gpa, "bitwarden://duo-callback?code=a"));
    try testing.expectError(error.BadCallback, parseCallback(gpa, "bitwarden://duo-callback?code=a%7Cb&state=s"));
    try testing.expectError(error.BadCallback, parseCallback(gpa, "bitwarden://duo-callback?code=a&state=s%7C"));
    try testing.expectError(error.BadCallback, parseCallback(gpa, "https://evil/webauthn-callback?data=x"));
    try testing.expectError(error.BadCallback, parseCallback(gpa, "bitwarden://webauthn-callback?data=notjson"));
}

test "duo auth url" {
    const gpa = testing.allocator;
    const u = (try duoAuthUrl(gpa, "{\"AuthUrl\":\"https://api-x.duosecurity.com/oauth/v1/authorize?a=b\"}")).?;
    defer gpa.free(u);
    try testing.expectEqualStrings("https://api-x.duosecurity.com/oauth/v1/authorize?a=b", u);
    try testing.expect((try duoAuthUrl(gpa, "{\"AuthUrl\":\"javascript:alert(1)\"}")) == null);
}
