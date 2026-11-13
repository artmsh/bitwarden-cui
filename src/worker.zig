//! The one thread that calls Session methods.
//!
//! Network and key derivation never block the UI loop: the UI submits one
//! job at a time, keeps drawing (the vault stays readable while a sync or a
//! save runs), and picks the result up on the frame after `wake` fired.
//!
//! Rules that make this safe (see Session.guard):
//! - only this thread calls Session methods, so the HTTP client, the tokens
//!   and the account need no locking;
//! - the vault is replaced or dropped only under Session.guard, which the UI
//!   holds for the whole frame while it reads the vault;
//! - locking is a flag: the UI stops showing the vault at once, and this
//!   thread wipes the keys as soon as the job in flight returns.
const std = @import("std");
const core = @import("core");
const secure = core.secure;
const api = core.api;
const edit = core.edit;
const Session = core.session.Session;

pub const Kind = enum {
    login,
    send_email,
    unlock,
    sync,
    create,
    update,
    delete,
    restore,
    folder_create,
    folder_rename,
    folder_delete,
    logout,
    /// master password re-prompt: check the password, change nothing
    verify,
    /// the server ended the session: log in again as the same account,
    /// keeping the vault, then sync
    relogin,
    /// Touch ID: unlock with it (the prompt blocks this thread, not the UI);
    /// turn it on (enroll, then one Touch ID to prove it opens the vault);
    /// turn it off
    touchid_unlock,
    touchid_enroll,
    touchid_forget,
};

/// Inputs of a job. Everything is copied into `arena` (backed by the
/// wiping allocator), so the UI may clear its buffers right after submit.
pub const Job = struct {
    kind: Kind,
    arena: std.heap.ArenaAllocator,
    server: []const u8 = "",
    email: []const u8 = "",
    password: []const u8 = "",
    two_factor: ?api.TwoFactorInput = null,
    draft: edit.Draft = .{ .kind = .login, .name = "" },
    organization_id: ?[]const u8 = null,
    collection_ids: []const []const u8 = &.{},
    id: []const u8 = "",
    name: []const u8 = "",
    permanent: bool = false,

    pub fn init(kind: Kind) Job {
        return .{ .kind = kind, .arena = .init(secure.allocator) };
    }

    pub fn dupe(self: *Job, s: []const u8) []const u8 {
        return self.arena.allocator().dupe(u8, s) catch "";
    }

    pub fn deinit(self: *Job) void {
        self.arena.deinit(); // the wiping allocator clears every buffer
    }
};

pub const Result = struct {
    kind: Kind,
    ok: bool = false,
    /// two-step login needed (owned by whoever takes the result)
    challenge: ?api.TwoFactorChallenge = null,
    /// login/unlock: the master password was wrong
    wrong_password: bool = false,
    /// the server no longer accepts this device's session: log in again
    session_expired: bool = false,
    /// update: refused, the item changed elsewhere since the edit began
    conflict: bool = false,
    /// Touch ID: the user canceled the prompt (nothing to report)
    canceled: bool = false,
    /// Touch ID: the enrollment was unusable and is deleted
    touchid_dropped: bool = false,
    /// create: the new item's id
    new_id: [64]u8 = @splat(0),
    new_id_len: usize = 0,
    message_buf: [512]u8 = @splat(0),
    message_len: usize = 0,

    pub fn message(self: *const Result) []const u8 {
        return self.message_buf[0..self.message_len];
    }

    fn setMessage(self: *Result, comptime fmt: []const u8, args: anytype) void {
        const m = std.fmt.bufPrint(self.message_buf[0 .. self.message_buf.len - 1], fmt, args) catch
            self.message_buf[0 .. self.message_buf.len - 1];
        self.message_len = m.len;
        self.message_buf[m.len] = 0;
    }
};

/// Test harness only: a sync waits while this is set.
pub var hold_sync: std.atomic.Value(bool) = .init(false);

pub const Worker = struct {
    io: std.Io,
    session: *Session,
    wake: *const fn () callconv(.c) void,

    mu: std.Io.Mutex = .init,
    cond: std.Io.Condition = .init,
    pending: ?Job = null,
    running: bool = false,
    done: ?Result = null,
    lock_requested: bool = false,
    logout_requested: bool = false,
    quit: bool = false,
    thread: ?std.Thread = null,
    /// the Secure Enclave (set by the GUI when this Mac has one)
    enclave: ?core.touchid.Enclave = null,
    current: Kind = .sync,

    pub fn start(self: *Worker) !void {
        self.thread = try std.Thread.spawn(.{ .stack_size = 8 * 1024 * 1024 }, loop, .{self});
    }

    /// Finish the job in flight, lock, and stop the thread.
    pub fn stop(self: *Worker) void {
        self.mu.lockUncancelable(self.io);
        self.quit = true;
        self.cond.signal(self.io);
        self.mu.unlock(self.io);
        if (self.thread) |t| t.join();
        self.thread = null;
        if (self.pending) |*j| j.deinit();
        self.pending = null;
    }

    /// Idle: nothing queued, nothing running, no result waiting.
    pub fn idle(self: *Worker) bool {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.pending == null and !self.running and self.done == null and !self.lock_requested and !self.logout_requested;
    }

    pub fn busyWith(self: *Worker) ?Kind {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.pending) |j| return j.kind;
        if (self.running) return self.current;
        return null;
    }

    /// Queue a job; false (and the job is freed) unless the worker is idle.
    pub fn submit(self: *Worker, job: Job) bool {
        var j = job;
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.pending != null or self.running or self.done != null or self.lock_requested or self.logout_requested) {
            j.deinit();
            return false;
        }
        self.pending = j;
        self.cond.signal(self.io);
        return true;
    }

    /// Wipe the keys and the decrypted vault once the job in flight (if
    /// any) returns. A queued job that has not started is dropped.
    pub fn requestLock(self: *Worker) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        self.lock_requested = true;
        if (self.pending) |*j| j.deinit();
        self.pending = null;
        self.cond.signal(self.io);
    }

    pub fn requestLogout(self: *Worker) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        self.logout_requested = true;
        if (self.pending) |*j| j.deinit();
        self.pending = null;
        self.cond.signal(self.io);
    }

    pub fn take(self: *Worker) ?Result {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const r = self.done;
        self.done = null;
        return r;
    }

    /// Deeper than any job goes (KDF, TLS, JSON, crypto); the worker stack is 8 MiB.
    const scrub_bytes = 1024 * 1024;

    fn loop(self: *Worker) void {
        while (true) {
            self.mu.lockUncancelable(self.io);
            while (self.pending == null and !self.quit and !self.lock_requested and !self.logout_requested)
                self.cond.waitUncancelable(self.io, &self.mu);
            if (self.lock_requested or self.logout_requested or self.quit) {
                const out = self.logout_requested;
                self.mu.unlock(self.io);
                if (out) self.session.logout() else self.session.lock();
                secure.scrubStack(scrub_bytes);
                self.mu.lockUncancelable(self.io);
                self.lock_requested = false;
                self.logout_requested = false;
                const q = self.quit;
                self.mu.unlock(self.io);
                self.wake();
                if (q) return;
                continue;
            }
            var job = self.pending.?;
            self.pending = null;
            self.running = true;
            self.current = job.kind;
            self.mu.unlock(self.io);

            var r: Result = .{ .kind = job.kind };
            core.api.clearErrorMessage();
            self.run(&job, &r);
            job.deinit();
            secure.scrubStack(scrub_bytes);

            self.mu.lockUncancelable(self.io);
            self.running = false;
            // a result nobody may act on any more (locked meanwhile) is dropped
            if (self.lock_requested or self.logout_requested) {
                if (r.challenge) |*c| c.deinit(self.session.gpa);
            } else {
                self.done = r;
            }
            self.mu.unlock(self.io);
            self.wake();
        }
    }

    fn run(self: *Worker, j: *Job, r: *Result) void {
        const s = self.session;
        switch (j.kind) {
            .login => {
                const out = s.login(j.server, j.email, j.password, j.two_factor) catch |e| return fail(r, e);
                switch (out) {
                    .ok => {
                        s.sync() catch |e| return fail(r, e);
                        r.ok = true;
                    },
                    .two_factor => |c| r.challenge = c,
                    .failed => |m| {
                        defer s.gpa.free(m);
                        r.setMessage("{s}", .{m});
                    },
                }
            },
            .relogin => {
                const out = s.relogin(j.password, null) catch |e| return fail(r, e);
                switch (out) {
                    .ok => {
                        s.sync() catch |e| return fail(r, e);
                        r.ok = true;
                    },
                    .two_factor => |c| r.challenge = c,
                    .failed => |m| {
                        defer s.gpa.free(m);
                        r.setMessage("{s}", .{m});
                    },
                }
            },
            .send_email => {
                s.sendEmailCode(j.server, j.email, j.password) catch |e| return fail(r, e);
                r.ok = true;
            },
            .unlock => {
                s.unlock(j.password) catch |e| return fail(r, e);
                r.ok = true;
            },
            .touchid_unlock => {
                const en = self.enclave orelse return r.setMessage("Touch ID is not available on this Mac.", .{});
                var key = core.touchid.unlockKey(s, en, "unlock your vault") catch |e| return failTouchId(r, e);
                defer key.wipe();
                s.unlockWithKey(key) catch |e| return fail(r, e);
                r.ok = true;
            },
            .touchid_enroll => {
                const en = self.enclave orelse return r.setMessage("Touch ID is not available on this Mac.", .{});
                core.touchid.enroll(s, en) catch |e| return fail(r, e);
                var key = core.touchid.unlockKey(s, en, "turn on Touch ID unlock") catch |e| {
                    core.touchid.forget(s);
                    return failTouchId(r, e);
                };
                defer key.wipe();
                var got: [64]u8 = undefined;
                var want: [64]u8 = undefined;
                defer secure.zero(&got);
                defer secure.zero(&want);
                key.toBytes(&got);
                (s.user_key orelse return fail(r, error.Locked)).toBytes(&want);
                if (!std.crypto.timing_safe.eql([64]u8, got, want)) {
                    core.touchid.forget(s);
                    return r.setMessage("Touch ID unlock could not be turned on.", .{});
                }
                r.ok = true;
            },
            .touchid_forget => {
                core.touchid.forget(s);
                r.ok = true;
            },
            .sync => {
                // the test harness holds a sync in flight to act while it runs
                while (hold_sync.load(.acquire)) self.io.sleep(.fromMilliseconds(5), .awake) catch {};
                s.sync() catch |e| return fail(r, e);
                r.ok = true;
            },
            .create => {
                const id = s.createCipher(&j.draft, j.organization_id, j.collection_ids) catch |e| return fail(r, e);
                defer s.gpa.free(id);
                const n = @min(id.len, r.new_id.len);
                @memcpy(r.new_id[0..n], id[0..n]);
                r.new_id_len = n;
                r.ok = true;
            },
            .update => {
                _ = s.updateCipher(j.id, &j.draft) catch |e| return fail(r, e);
                r.ok = true;
            },
            .delete => {
                s.deleteCipher(j.id, j.permanent) catch |e| return fail(r, e);
                r.ok = true;
            },
            .restore => {
                s.restoreCipher(j.id) catch |e| return fail(r, e);
                r.ok = true;
            },
            .folder_create => {
                s.gpa.free(s.createFolder(j.name) catch |e| return fail(r, e));
                r.ok = true;
            },
            .folder_rename => {
                s.renameFolder(j.id, j.name) catch |e| return fail(r, e);
                r.ok = true;
            },
            .folder_delete => {
                s.deleteFolder(j.id) catch |e| return fail(r, e);
                r.ok = true;
            },
            .logout => {
                s.logout();
                r.ok = true;
            },
            .verify => {
                r.ok = s.verifyPassword(j.password) catch |e| return fail(r, e);
                if (!r.ok) {
                    r.wrong_password = true;
                    r.setMessage("Invalid master password.", .{});
                }
            },
        }
    }

    fn failTouchId(r: *Result, e: anyerror) void {
        r.ok = false;
        switch (e) {
            error.TouchIdCanceled => r.canceled = true,
            error.TouchIdLockout => r.setMessage("Touch ID is locked after too many tries. Unlock with your master password; Touch ID works again once the Mac has been unlocked with its password.", .{}),
            error.NotEnrolled => {
                r.touchid_dropped = true;
                r.setMessage("Touch ID unlock is off: its key is no longer stored on this Mac. Unlock with your master password; you can turn it on again in Settings.", .{});
            },
            error.TouchIdInvalid => {
                r.touchid_dropped = true;
                r.setMessage("Touch ID unlock was turned off: its key no longer opens this vault (the fingerprints or the account's keys changed). Unlock with your master password, then turn it on again in Settings.", .{});
            },
            else => fail(r, e),
        }
    }

    fn fail(r: *Result, e: anyerror) void {
        r.ok = false;
        switch (e) {
            error.WrongPassword => {
                r.wrong_password = true;
                r.setMessage("Invalid master password.", .{});
            },
            error.SessionExpired => {
                r.session_expired = true;
                r.setMessage("Your session has expired. Log in again.", .{});
            },
            error.Conflict, error.ItemGone => {
                r.conflict = true;
                var buf: [512]u8 = undefined;
                r.setMessage("{s}", .{core.session.describeError(&buf, e)});
            },
            else => {
                var buf: [512]u8 = undefined;
                r.setMessage("{s}", .{core.session.describeError(&buf, e)});
            },
        }
    }
};
