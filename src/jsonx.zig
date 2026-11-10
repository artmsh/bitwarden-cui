//! Case-insensitive access to std.json.Value. Bitwarden and Vaultwarden have
//! used both PascalCase and camelCase keys over the years (identity responses
//! still use "Key", "PrivateKey", "Kdf"); lookups accept either.
const std = @import("std");
const Value = std.json.Value;

pub fn get(v: Value, key: []const u8) ?Value {
    const obj = switch (v) {
        .object => |o| o,
        else => return null,
    };
    if (obj.get(key)) |x| return x;
    var it = obj.iterator();
    while (it.next()) |e| {
        if (std.ascii.eqlIgnoreCase(e.key_ptr.*, key)) return e.value_ptr.*;
    }
    return null;
}

/// The stored key name that matches `key` case-insensitively, if any.
pub fn keyName(obj: *const std.json.ObjectMap, key: []const u8) ?[]const u8 {
    if (obj.contains(key)) return key;
    var it = obj.iterator();
    while (it.next()) |e| {
        if (std.ascii.eqlIgnoreCase(e.key_ptr.*, key)) return e.key_ptr.*;
    }
    return null;
}

pub fn str(v: Value, key: []const u8) ?[]const u8 {
    const x = get(v, key) orelse return null;
    return switch (x) {
        .string => |s| s,
        else => null,
    };
}

/// A non-empty string, or null.
pub fn strNonEmpty(v: Value, key: []const u8) ?[]const u8 {
    const s = str(v, key) orelse return null;
    return if (s.len == 0) null else s;
}

pub fn int(v: Value, key: []const u8) ?i64 {
    const x = get(v, key) orelse return null;
    return switch (x) {
        .integer => |i| i,
        .float => |f| if (f == @trunc(f)) @intFromFloat(f) else null,
        .number_string => |s| std.fmt.parseInt(i64, s, 10) catch null,
        .string => |s| std.fmt.parseInt(i64, s, 10) catch null,
        else => null,
    };
}

pub fn boolean(v: Value, key: []const u8) ?bool {
    const x = get(v, key) orelse return null;
    return switch (x) {
        .bool => |b| b,
        else => null,
    };
}

pub fn array(v: Value, key: []const u8) []const Value {
    const x = get(v, key) orelse return &.{};
    return switch (x) {
        .array => |a| a.items,
        else => &.{},
    };
}

pub fn object(v: Value, key: []const u8) ?Value {
    const x = get(v, key) orelse return null;
    return switch (x) {
        .object => x,
        else => null,
    };
}

/// Set `key` on an object, reusing the existing spelling of the key if any.
pub fn put(obj: *std.json.ObjectMap, gpa: std.mem.Allocator, key: []const u8, value: Value) !void {
    const k = keyName(obj, key) orelse key;
    try obj.put(gpa, k, value);
}

pub fn remove(obj: *std.json.ObjectMap, key: []const u8) void {
    if (keyName(obj, key)) |k| _ = obj.orderedRemove(k);
}

test "case-insensitive lookups" {
    const gpa = std.testing.allocator;
    const p = try std.json.parseFromSlice(Value, gpa,
        \\{"Key":"2.a|b|c","kdfIterations":600000,"Obj":{"x":true},"Arr":[1,2]}
    , .{});
    defer p.deinit();
    try std.testing.expectEqualStrings("2.a|b|c", str(p.value, "key").?);
    try std.testing.expectEqual(@as(i64, 600000), int(p.value, "KdfIterations").?);
    try std.testing.expect(boolean(object(p.value, "obj").?, "X").?);
    try std.testing.expectEqual(@as(usize, 2), array(p.value, "arr").len);
}
