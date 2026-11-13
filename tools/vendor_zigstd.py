#!/usr/bin/env python3
"""Re-create vendor/zigstd from the installed Zig's std and patch it.

    python3 -I tools/vendor_zigstd.py          # writes vendor/zigstd/*.zig and vendor/zigstd.patch

The patch makes macOS judge server certificates (vendor/zigstd/README.md).
Every replacement asserts it matched exactly once, so a Zig upgrade that
moves the patched code fails here instead of silently dropping a change.
"""
import os, re, shutil, subprocess

def sub(s, old, new, count=1):
    n = s.count(old)
    assert n == count, (old[:80], n)
    return s.replace(old, new)

guard = '''
// bitwarden-cui patch: a copy of Zig 0.17.1's {path}, patched so that
// the operating system judges server certificates (see vendor/zigstd/README.md).
comptime {{
    if (!std.mem.eql(u8, builtin.zig_version_string, "0.17.1"))
        @compileError("vendor/zigstd is patched from Zig 0.17.1's std; re-vendor it for Zig " ++ builtin.zig_version_string);
}}
'''
repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
root = os.path.join(repo, "vendor", "zigstd")
zon = subprocess.check_output(["zig", "env"], text=True)  # ZON, not JSON
field = lambda k: re.search(r'\.' + k + r' = "([^"]*)"', zon).group(1)
assert field("version") == "0.17.1", "the patch is written against Zig 0.17.1, not " + field("version")
std_dir = field("std_dir")
for src, dst in (("http/Client.zig", "http_client.zig"), ("crypto/tls/Client.zig", "tls_client.zig")):
    shutil.copyfile(os.path.join(std_dir, src), os.path.join(root, dst))
    os.chmod(os.path.join(root, dst), 0o644)
# ---------------- tls_client.zig ----------------
p = root + '/tls_client.zig'; s = open(p).read()
s = sub(s, 'const std = @import("../../std.zig");\n',
        'const std = @import("std");\n' + guard.format(path='lib/std/crypto/tls/Client.zig'))
s = sub(s, '''            bundle: *Certificate.Bundle,
        },
    },''', '''            bundle: *Certificate.Bundle,
        },
        /// bitwarden-cui patch: the platform decides whether the chain is
        /// trusted for `host` (macOS: SecTrustEvaluateWithError with an SSL
        /// policy). It gets every certificate the server sent, DER, in the
        /// order sent (the server's own first), and builds the path itself.
        platform: *const fn (chain: []const []const u8, host: []const u8) error{TlsCertificateNotVerified}!void,
    },''')
s = sub(s, '''                        const certs_size = hsd.decode(u24);
                        const certs = try hsd.sub(certs_size);
''', '''                        const certs_size = hsd.decode(u24);
                        const certs = try hsd.sub(certs_size);

                        // bitwarden-cui patch: hand the whole chain to the
                        // platform. The handshake signature is still checked
                        // below against the first certificate's key.
                        if (options.ca == .platform) {
                            var ders: [max_platform_chain][]const u8 = undefined;
                            var n: usize = 0;
                            var chain_decoder = certs;
                            while (!chain_decoder.eof()) {
                                try chain_decoder.ensure(3);
                                const cert_size = chain_decoder.decode(u24);
                                const certd = try chain_decoder.sub(cert_size);
                                if (tls_version == .tls_1_3) {
                                    try chain_decoder.ensure(2);
                                    const total_ext_size = chain_decoder.decode(u16);
                                    _ = try chain_decoder.sub(total_ext_size);
                                }
                                if (n == 0) {
                                    const leaf_cert: Certificate = .{
                                        .buffer = certd.buf,
                                        .index = @intCast(certd.idx),
                                    };
                                    const leaf = try leaf_cert.parse();
                                    try main_cert_pub_key.init(leaf.pub_key_algo, leaf.pubKey());
                                }
                                if (n == ders.len) return error.TlsCertificateNotVerified;
                                ders[n] = certd.rest();
                                n += 1;
                            }
                            if (n == 0) return error.TlsCertificateNotVerified;
                            try options.ca.platform(ders[0..n], host);
                            handshake_state = .trust_chain_established;
                            cert_buf_index += 1;
                            break :cert;
                        }
''')
s = sub(s, '''                            switch (options.ca) {
                                .no_verification => {''', '''                            switch (options.ca) {
                                .platform => unreachable, // handled above (bitwarden-cui patch)
                                .no_verification => {''')
s = sub(s, 'pub const min_buffer_len = tls.max_ciphertext_record_len;\n',
        'pub const min_buffer_len = tls.max_ciphertext_record_len;\n\n/// bitwarden-cui patch: most certificates a server may send in one chain.\nconst max_platform_chain = 16;\n')
open(p, 'w').write(s)

# ---------------- http_client.zig ----------------
p = root + '/http_client.zig'; s = open(p).read()
s = sub(s, 'const std = @import("../std.zig");\n',
        'const std = @import("std");\n' + guard.format(path='lib/std/http/Client.zig') +
        'const TlsClient = @import("tls_client.zig");\n')
s = sub(s, 'std.crypto.tls.Client', 'TlsClient', count=s.count('std.crypto.tls.Client'))
s = sub(s, '''ca_bundle_lock: if (disable_tls) void else Io.RwLock = if (disable_tls) {} else .init,
ca_bundle: if (disable_tls) void else std.crypto.Certificate.Bundle = if (disable_tls) {} else .empty,
''', '''/// bitwarden-cui patch: decides whether a server's certificate chain is
/// trusted for its host name (the operating system's trust evaluation).
/// Replaces std's ca_bundle, which on macOS is every certificate in two
/// keychain files with their trust settings ignored.
verify_chain: if (disable_tls) void else *const fn (chain: []const []const u8, host: []const u8) error{TlsCertificateNotVerified}!void,
''')
s = sub(s, '''/// The time used to decide whether certificates are expired.
///
/// When this is `null`, the next time this client performs an HTTPS request,
/// it will first check the time and rescan the system for root certificates.
now: ?Io.Timestamp = null,

''', '')
s = sub(s, '''        /// Asserts that `client.now` is non-null.
''', '')
s = sub(s, '''                // TODO data race here on ca_bundle if the user sets `now` to null
''', '')
s = sub(s, '''                        .ca = .{ .bundle = .{
                            .gpa = client.allocator,
                            .io = client.io,
                            .lock = &client.ca_bundle_lock,
                            .bundle = &client.ca_bundle,
                        } },''', '''                        .ca = .{ .platform = client.verify_chain },''')
s = sub(s, '.realtime_now = client.now.?,', '.realtime_now = Io.Clock.real.now(client.io),')
s = sub(s, '''    if (!disable_tls) client.ca_bundle.deinit(client.allocator);
''', '')
s = sub(s, '''    if (protocol == .tls) tls: {
        if (disable_tls) unreachable;
        {
            try client.ca_bundle_lock.lockShared(io);
            defer client.ca_bundle_lock.unlockShared(io);
            if (client.now != null) break :tls;
        }
        var bundle: std.crypto.Certificate.Bundle = .empty;
        defer bundle.deinit(client.allocator);
        const now = Io.Clock.real.now(io);
        bundle.rescan(client.allocator, io, now) catch |err| switch (err) {
            error.Canceled => |e| return e,
            else => return error.CertificateBundleLoadFailure,
        };
        try client.ca_bundle_lock.lock(io);
        defer client.ca_bundle_lock.unlock(io);
        client.now = now;
        std.mem.swap(std.crypto.Certificate.Bundle, &client.ca_bundle, &bundle);
    }
''', '''    if (protocol == .tls and disable_tls) unreachable;
''')
open(p, 'w').write(s)

# ---- pass 2: std.http.BodyWriter.client_request is typed *std.http.Client.Request ----
p = root + '/http_client.zig'; s = open(p).read()
s = sub(s, '                .client_request = r,\n',
        '                .client_request = null, // bitwarden-cui patch: std.http.BodyWriter wants std\'s Request type\n', count=3)
s = sub(s, '''        bw.writer.end = body.len;
        try bw.end();
        try r.connection.?.flush();''', '''        bw.writer.end = body.len;
        try bw.end();
        r.payload_pending = false; // bitwarden-cui patch: what BodyWriter.end does via client_request
        try r.connection.?.flush();''')
s = sub(s, '''        try body.writer.writeAll(payload);
        try body.end();
        try req.connection.?.flush();''', '''        try body.writer.writeAll(payload);
        try body.end();
        req.payload_pending = false; // bitwarden-cui patch: what BodyWriter.end does via client_request
        try req.connection.?.flush();''')
s = sub(s, ''') RequestError!Request {
    const io = client.io;

    if (std.debug.runtime_safety) {''', ''') RequestError!Request {
    if (std.debug.runtime_safety) {''')
# a read that was canceled (the caller's timeout) fails in the connection's
# reader, not the body reader: there is no body error to return
s = sub(s, '''        error.ReadFailed => return response.bodyErr().?,''', '''        error.ReadFailed => return response.bodyErr() orelse error.ReadFailed, // bitwarden-cui patch''', count=2)
open(p, 'w').write(s)

# the reviewable diff against upstream
diff = []
for src, dst in (("crypto/tls/Client.zig", "tls_client.zig"), ("http/Client.zig", "http_client.zig")):
    r = subprocess.run(["diff", "-u", "--label", "zig-0.17.1/lib/std/" + src, "--label", "vendor/zigstd/" + dst,
                        os.path.join(std_dir, src), os.path.join(root, dst)], capture_output=True, text=True)
    assert r.returncode == 1, r.stderr
    diff.append(r.stdout)
open(os.path.join(repo, "vendor", "zigstd.patch"), "w").write("".join(diff))
print("vendor/zigstd re-created from", std_dir)
