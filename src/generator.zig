//! Password and passphrase generator with the official clients' character
//! sets and rules. Randomness: arc4random_uniform (kernel CSPRNG, unbiased).
const std = @import("std");
const secure = @import("secure.zig");

extern "c" fn arc4random_uniform(upper: u32) u32;

fn uniform(n: usize) usize {
    return arc4random_uniform(@intCast(n));
}

pub const PasswordOptions = struct {
    length: u32 = 20,
    uppercase: bool = true,
    lowercase: bool = true,
    numbers: bool = true,
    special: bool = true,
    min_numbers: u32 = 1,
    min_special: u32 = 1,
    avoid_ambiguous: bool = false,
};

pub const PassphraseOptions = struct {
    words: u32 = 6,
    separator: u8 = '-',
    capitalize: bool = false,
    include_number: bool = false,
};

const upper_all = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const upper_unamb = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const lower_all = "abcdefghijklmnopqrstuvwxyz";
const lower_unamb = "abcdefghijkmnopqrstuvwxyz";
const number_all = "0123456789";
const number_unamb = "23456789";
const special_chars = "!@#$%^&*";

pub const wordlist_text = @embedFile("eff_large_wordlist.txt");

/// Writes into `out` (at least 128 bytes) and returns the password.
pub fn password(opts_in: PasswordOptions, out: []u8) []u8 {
    var o = opts_in;
    if (!o.uppercase and !o.lowercase and !o.numbers and !o.special) o.lowercase = true;
    if (!o.numbers) o.min_numbers = 0;
    if (!o.special) o.min_special = 0;
    // an enabled class always contributes at least one character
    if (o.numbers and o.min_numbers == 0) o.min_numbers = 1;
    if (o.special and o.min_special == 0) o.min_special = 1;
    o.min_numbers = @min(o.min_numbers, 9);
    o.min_special = @min(o.min_special, 9);
    // minimum one of each enabled class, as the official generator does
    const min_upper: u32 = @intFromBool(o.uppercase);
    const min_lower: u32 = @intFromBool(o.lowercase);
    const min_len = min_upper + min_lower + o.min_numbers + o.min_special;
    const len: u32 = std.math.clamp(@max(o.length, min_len), 5, 128);

    const U = if (o.avoid_ambiguous) upper_unamb else upper_all;
    const L = if (o.avoid_ambiguous) lower_unamb else lower_all;
    const N = if (o.avoid_ambiguous) number_unamb else number_all;

    // positions: which class each character comes from
    var classes: [128]u8 = undefined;
    var n: usize = 0;
    for (0..min_upper) |_| {
        classes[n] = 'u';
        n += 1;
    }
    for (0..min_lower) |_| {
        classes[n] = 'l';
        n += 1;
    }
    for (0..o.min_numbers) |_| {
        classes[n] = 'n';
        n += 1;
    }
    for (0..o.min_special) |_| {
        classes[n] = 's';
        n += 1;
    }
    while (n < len) : (n += 1) classes[n] = 'a';
    // Fisher–Yates with an unbiased source
    var i: usize = len;
    while (i > 1) {
        i -= 1;
        const j = uniform(i + 1);
        std.mem.swap(u8, &classes[i], &classes[j]);
    }
    var all_buf: [26 + 26 + 10 + 8]u8 = undefined;
    var all_n: usize = 0;
    if (o.uppercase) {
        @memcpy(all_buf[all_n..][0..U.len], U);
        all_n += U.len;
    }
    if (o.lowercase) {
        @memcpy(all_buf[all_n..][0..L.len], L);
        all_n += L.len;
    }
    if (o.numbers) {
        @memcpy(all_buf[all_n..][0..N.len], N);
        all_n += N.len;
    }
    if (o.special) {
        @memcpy(all_buf[all_n..][0..special_chars.len], special_chars);
        all_n += special_chars.len;
    }
    const all = all_buf[0..all_n];
    for (classes[0..len], 0..) |c, k| {
        const set = switch (c) {
            'u' => U,
            'l' => L,
            'n' => N,
            's' => special_chars,
            else => all,
        };
        out[k] = set[uniform(set.len)];
    }
    secure.zero(&classes);
    return out[0..len];
}

pub const Words = struct {
    list: [7776][]const u8,

    pub fn init() Words {
        var w: Words = .{ .list = undefined };
        var it = std.mem.tokenizeScalar(u8, wordlist_text, '\n');
        var n: usize = 0;
        while (it.next()) |word| : (n += 1) w.list[n] = word;
        std.debug.assert(n == 7776);
        return w;
    }
};

/// Writes into `out` (at least 20 * (9 + 2) bytes) and returns the passphrase.
pub fn passphrase(words: *const Words, opts: PassphraseOptions, out: []u8) []u8 {
    const count: u32 = std.math.clamp(opts.words, 3, 20);
    const number_at: usize = if (opts.include_number) uniform(count) else count;
    var n: usize = 0;
    for (0..count) |i| {
        if (i > 0 and opts.separator != 0) {
            out[n] = opts.separator;
            n += 1;
        }
        const w = words.list[uniform(words.list.len)];
        @memcpy(out[n..][0..w.len], w);
        if (opts.capitalize) out[n] = std.ascii.toUpper(out[n]);
        n += w.len;
        if (i == number_at) {
            out[n] = '0' + @as(u8, @intCast(uniform(10)));
            n += 1;
        }
    }
    return out[0..n];
}

test "password rules" {
    var buf: [128]u8 = undefined;
    for (0..200) |_| {
        const p = password(.{ .length = 14, .min_numbers = 3, .min_special = 2, .avoid_ambiguous = true }, &buf);
        try std.testing.expectEqual(@as(usize, 14), p.len);
        var nums: usize = 0;
        var specials: usize = 0;
        var up: usize = 0;
        var low: usize = 0;
        for (p) |c| {
            if (std.ascii.isDigit(c)) nums += 1;
            if (std.mem.indexOfScalar(u8, special_chars, c) != null) specials += 1;
            if (std.ascii.isUpper(c)) up += 1;
            if (std.ascii.isLower(c)) low += 1;
            try std.testing.expect(std.mem.indexOfScalar(u8, "IOl01", c) == null);
        }
        try std.testing.expect(nums >= 3 and specials >= 2 and up >= 1 and low >= 1);
    }
    try std.testing.expectEqual(@as(usize, 5), password(.{ .length = 1, .special = false, .min_numbers = 1 }, &buf).len);
}

test "passphrase" {
    const w = Words.init();
    var buf: [256]u8 = undefined;
    const p = passphrase(&w, .{ .words = 4, .separator = '.', .capitalize = true, .include_number = true }, &buf);
    try std.testing.expectEqual(@as(usize, 3), std.mem.count(u8, p, "."));
    try std.testing.expect(std.ascii.isUpper(p[0]));
    var digits: usize = 0;
    for (p) |c| digits += @intFromBool(std.ascii.isDigit(c));
    try std.testing.expectEqual(@as(usize, 1), digits);
}
