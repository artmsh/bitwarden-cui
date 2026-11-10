//! Memory hygiene for secrets.
//!
//! - `zero`: a wipe the optimizer cannot remove.
//! - `allocator`: a Zig allocator that wipes every block on free and never
//!   lets the C library move a block without wiping the old copy. Blocks of
//!   1 MiB and more (the Argon2id work area, a sync's response and JSON)
//!   come from mmap and are unmapped on free.
//! - `cAllocWipe*`: the same policy with the C ABI CUI expects
//!   (`cui_allocator`), so CUI's undo buffers, frame arena and component
//!   state are wiped when released.
//! - `hardenProcess`: no core dumps.
const std = @import("std");
const Allocator = std.mem.Allocator;
const Alignment = std.mem.Alignment;

pub fn zero(buf: []u8) void {
    std.crypto.secureZero(u8, @volatileCast(buf));
}

/// Zero `n` bytes of stack below the caller's frame. Functions that have
/// returned leave key schedules, HMAC pads and by-value keys there; a
/// thread calls this after handling secrets (the worker after each job).
pub noinline fn scrubStack(comptime n: usize) void {
    var buf: [n]u8 = undefined;
    zero(&buf);
    std.mem.doNotOptimizeAway(&buf);
}

pub fn zeroConst(buf: []const u8) void {
    zero(@constCast(buf));
}

/// Free a secret slice allocated with `a` after wiping it.
pub fn free(a: Allocator, buf: []const u8) void {
    zero(@constCast(buf));
    a.free(buf);
}

const backing = std.heap.c_allocator;
const pages = std.heap.page_allocator;

/// From this size on a block is mapped on its own. Wiping on free dirties
/// every page of a freed block, and malloc may keep large freed blocks
/// mapped for minutes (measured: the 64 MiB Argon2id area plus ~13 MiB of
/// sync buffers, resident after unlock); unmapping returns them at once.
/// A block never changes side: resizes across this size are refused, so the
/// caller copies (and the old block is wiped and freed on its own side).
const big = 1 << 20;

fn wAlloc(_: *anyopaque, len: usize, alignment: Alignment, ret_addr: usize) ?[*]u8 {
    if (len >= big) return pages.rawAlloc(len, alignment, ret_addr);
    return backing.vtable.alloc(backing.ptr, len, alignment, ret_addr);
}

fn wResize(_: *anyopaque, memory: []u8, alignment: Alignment, new_len: usize, ret_addr: usize) bool {
    if ((memory.len >= big) != (new_len >= big)) return false;
    if (memory.len >= big) {
        // shrinking would unmap the tail before it could be wiped
        if (new_len < memory.len) return false;
        return pages.rawResize(memory, alignment, new_len, ret_addr);
    }
    if (new_len < memory.len) {
        // the tail is about to be handed back to malloc: wipe it first
        if (!backing.vtable.resize(backing.ptr, memory, alignment, new_len, ret_addr)) return false;
        zero(memory[new_len..]);
        return true;
    }
    return backing.vtable.resize(backing.ptr, memory, alignment, new_len, ret_addr);
}

fn wRemap(ctx: *anyopaque, memory: []u8, alignment: Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
    // Only in-place changes; anything else goes through alloc+copy+free so the
    // old block is wiped by wFree (a libc realloc would free it unwiped).
    if (wResize(ctx, memory, alignment, new_len, ret_addr)) return memory.ptr;
    return null;
}

fn wFree(_: *anyopaque, memory: []u8, alignment: Alignment, ret_addr: usize) void {
    // a block freed with another length than it has would go to the wrong
    // side (free() on a mapping, or munmap of the wrong range): stop instead
    if (memory.len >= big) {
        std.debug.assert(std.c.malloc_size(memory.ptr) == 0);
    } else {
        std.debug.assert(std.c.malloc_size(memory.ptr) >= memory.len);
    }
    zero(memory);
    if (memory.len >= big) return pages.rawFree(memory, alignment, ret_addr);
    backing.vtable.free(backing.ptr, memory, alignment, ret_addr);
}

var dummy: u8 = 0;

/// The process-wide wiping allocator. Thread safe (malloc is).
pub const allocator: Allocator = .{
    .ptr = &dummy,
    .vtable = &.{ .alloc = wAlloc, .resize = wResize, .remap = wRemap, .free = wFree },
};

test "big blocks: mapped, never resized across the threshold, wiped and unmapped" {
    const a = allocator;
    const s = try a.alloc(u8, big + 5);
    @memset(s, 0xAB);
    try std.testing.expect(!a.resize(s, 10)); // would cross to malloc
    try std.testing.expect(!a.resize(s, big + 1)); // shrinking a mapping: refused
    a.free(s);
    const t = try a.alloc(u8, 100);
    try std.testing.expect(!a.resize(t, big)); // would cross to mmap
    const u = try a.realloc(t, 2 * big); // copies across instead
    try std.testing.expectEqual(@as(usize, 2 * big), u.len);
    a.free(u);
}

// ---- C ABI (cui_allocator) ----

pub fn cAllocWipe(size: usize, user: ?*anyopaque) callconv(.c) ?*anyopaque {
    _ = user;
    return std.c.malloc(size);
}

pub fn cFreeWipe(ptr: ?*anyopaque, user: ?*anyopaque) callconv(.c) void {
    _ = user;
    const p = ptr orelse return;
    const n = std.c.malloc_size(p);
    zero(@as([*]u8, @ptrCast(p))[0..n]);
    std.c.free(p);
}

pub fn cReallocWipe(ptr: ?*anyopaque, size: usize, user: ?*anyopaque) callconv(.c) ?*anyopaque {
    const old = ptr orelse return std.c.malloc(size);
    if (size == 0) {
        cFreeWipe(old, user);
        return null;
    }
    const old_n = std.c.malloc_size(old);
    if (size <= old_n) return old; // fits in the block malloc already gave us
    const new = std.c.malloc(size) orelse return null;
    @memcpy(@as([*]u8, @ptrCast(new))[0..old_n], @as([*]const u8, @ptrCast(old))[0..old_n]);
    cFreeWipe(old, user);
    return new;
}

pub fn hardenProcess() void {
    // No core files: a crash must not write the decrypted vault to disk.
    const lim: std.c.rlimit = .{ .cur = 0, .max = 0 };
    _ = std.c.setrlimit(.CORE, &lim);
}

test "wiping allocator round trip" {
    const a = allocator;
    var s = try a.alloc(u8, 100);
    @memset(s, 0xAA);
    s = try a.realloc(s, 5000);
    try std.testing.expectEqual(@as(u8, 0xAA), s[99]);
    s = try a.realloc(s, 10);
    a.free(s);
    const p = cAllocWipe(64, null).?;
    const q = cReallocWipe(p, 4096, null).?;
    cFreeWipe(q, null);
}
