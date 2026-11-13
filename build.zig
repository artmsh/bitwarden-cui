const std = @import("std");

const app_name = "BitwardenCUI";

/// CUI core sources (vendor/cui, upstream CMakeLists CUI_CORE_SOURCES) plus
/// the embedded fonts and the Cocoa app layer.
const cui_c_sources = [_][]const u8{
    "src/cui_core.c",        "src/cui_theme.c",       "src/cui_draw.c",
    "src/cui_text.c",        "src/cui_layout.c",      "src/cui_widgets.c",
    "src/cui_controls.c",    "src/cui_textedit.c",    "src/cui_overlay.c",
    "src/cui_data.c",        "src/cui_charts.c",      "src/cui_extras.c",
    "src/cui_actions.c",     "src/cui_pickers.c",     "src/cui_disclosure.c",
    "src/cui_grid.c",        "src/cui_treetable.c",   "src/cui_code.c",
    "src/cui_markdown.c",    "src/cui_editor.c",      "src/cui_diff.c",
    "src/cui_tools.c",       "src/cui_hex.c",         "src/cui_social.c",
    "src/cui_media.c",       "src/cui_planning.c",    "src/cui_chrome.c",
    "src/cui_dock.c",        "src/cui_viz.c",         "src/cui_motion.c",
    "src/cui_ai.c",          "src/cui_image.c",       "src/cui_nodes.c",
    "src/cui_flame.c",       "src/cui_curves.c",      "src/cui_timeline.c",
    "src/cui_dials.c",       "src/cui_month.c",       "src/cui_strings.c",
    "src/cui_devtools.c",    "src/cui_graph.c",       "src/cui_devpanels.c",
    "src/cui_regex.c",       "src/cui_devviews.c",    "src/cui_tour.c",
    "src/cui_photo.c",       "src/cui_files.c",       "src/cui_terminal.c",
    "src/cui_emoji.c",       "src/render/cui_render_sw.c",
    "src/render/cui_render_gl.c", "src/cui_font_data.c", "src/cui_inflate.c",
    "src/platform/cui_app.c", "src/platform/cui_dialogs.c",
    // right-to-left text: bidi order and the OpenType shaper (CUI_TEXT_SHAPING)
    "src/cui_bidi.c",        "src/cui_shape.c",
};

pub fn build(b: *std.Build) void {
    var query = b.standardTargetOptionsQueryOnly(.{});
    query.os_tag = .macos;
    query.os_version_min = .{ .semver = .{ .major = 13, .minor = 0, .patch = 0 } };
    // Naming the OS makes the query non-native, which would mean the generic
    // baseline CPU; tune for Apple silicon from the M1 on instead.
    if ((query.cpu_arch == null or query.cpu_arch == .aarch64) and query.cpu_model == .determined_by_arch_os)
        query.cpu_model = .{ .explicit = &std.Target.aarch64.cpu.apple_m1 };
    const target = b.resolveTargetQuery(query);
    const optimize = b.standardOptimizeOption(.{});

    // The SDK path comes from xcrun at configure time; the configuration
    // cache cannot see that, so opt out of it.
    b.graph.poisonCache();
    const sdk = std.zig.system.darwin.getSdk(b.allocator, b.graph.io, &target.result) orelse
        @panic("macOS SDK not found (install Xcode or the command line tools)");
    const sdk_include = b.pathJoin(&.{ sdk, "usr/include" });
    const sdk_frameworks = b.pathJoin(&.{ sdk, "System/Library/Frameworks" });
    const sdk_lib = b.pathJoin(&.{ sdk, "usr/lib" });

    // ---- Touch ID: the Secure Enclave half is Swift (CryptoKit), one object
    // with C entry points (src/platform/touchid.swift) ----
    const swiftc = b.addSystemCommand(&.{ "swiftc", "-parse-as-library", "-emit-object", "-O", "-target", "arm64-apple-macos13.0", "-module-name", "bwtouch", "-sdk", sdk });
    swiftc.addFileArg(b.path("src/platform/touchid.swift"));
    swiftc.addArg("-o");
    const touchid_obj = swiftc.addOutputFileArg("touchid.o");
    const swift_lib = b.pathJoin(&.{ sdk, "usr/lib/swift" });

    // ---- CUI (vendored, patched: see vendor/cui-bitwarden-cui.patch) ----
    const cui_mod = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true });
    const cui_flags = [_][]const u8{
        "-std=c99",                "-DGL_SILENCE_DEPRECATION",
        "-DCUI_TEXT_SHAPING",
        "-ffunction-sections",     "-fdata-sections",
        "-Wno-deprecated-declarations",
        // Zig enables UBSan in Debug; CUI is not UBSan-clean upstream.
        "-fno-sanitize=undefined",
    };
    cui_mod.addCSourceFiles(.{ .root = b.path("vendor/cui"), .files = &cui_c_sources, .flags = &cui_flags });
    cui_mod.addCSourceFile(.{
        .file = b.path("vendor/cui/src/platform/cui_app_cocoa.m"),
        .flags = &.{ "-fobjc-arc", "-DGL_SILENCE_DEPRECATION", "-Wno-deprecated-declarations" },
    });
    addSdk(cui_mod, b, sdk_include, sdk_frameworks, sdk_lib);
    cui_mod.addIncludePath(b.path("vendor/cui/include"));
    cui_mod.addIncludePath(b.path("vendor/cui/src"));
    cui_mod.addIncludePath(b.path("vendor/cui/third_party"));
    const cui_lib = b.addLibrary(.{ .name = "cui", .root_module = cui_mod, .linkage = .static });

    // ---- C headers for Zig (CUI + the macOS platform shim) ----
    const tc = b.addTranslateC(.{ .root_source_file = b.path("src/c.h"), .target = target, .optimize = optimize });
    tc.addIncludePath(b.path("vendor/cui/include"));
    tc.addIncludePath(b.path("src/platform"));
    tc.addSystemIncludePath(.{ .cwd_relative = sdk_include });
    const c_mod = tc.createModule();

    // ---- Zig 0.17.1's HTTP/TLS clients, patched: macOS judges certificates ----
    const zigstd_mod = b.createModule(.{
        .root_source_file = b.path("vendor/zigstd/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    // ---- core: crypto, protocol, vault model (no UI, no Cocoa) ----
    const core_mod = b.createModule(.{
        .root_source_file = b.path("src/core.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    addTrust(core_mod, b, zigstd_mod, sdk_include, sdk_frameworks, sdk_lib);

    // ---- platform shim (Objective-C: pasteboard, keychain, secure input) ----
    const shim_flags = [_][]const u8{ "-fobjc-arc", "-Wall", "-Wextra" };

    // ---- GUI app ----
    const app_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .strip = if (optimize == .debug) null else true,
    });
    app_mod.addImport("core", core_mod);
    app_mod.addImport("c", c_mod);
    // Benchmarks only (never in a release): with BWCUI_BENCH_UNLOCK=1 the app
    // reads the master password from stdin and submits the lock screen once,
    // so a locked account can be opened in the real window without typing.
    const opts = b.addOptions();
    opts.addOption(bool, "bench_unlock", b.option(bool, "bench-unlock", "Benchmark build: unlock from stdin (BWCUI_BENCH_UNLOCK=1)") orelse false);
    app_mod.addOptions("build_options", opts);
    app_mod.addCSourceFile(.{ .file = b.path("src/platform/macos.m"), .flags = &shim_flags });
    addTouchId(app_mod, touchid_obj, swift_lib);
    app_mod.addIncludePath(b.path("src/platform"));
    app_mod.addIncludePath(b.path("vendor/cui/include"));
    addSdk(app_mod, b, sdk_include, sdk_frameworks, sdk_lib);
    app_mod.linkLibrary(cui_lib);
    linkFrameworks(app_mod);
    const app = b.addExecutable(.{ .name = app_name, .root_module = app_mod });
    app.dead_strip_dylibs = true;
    // Same as the CUI docs' -Wl,-dead_strip: drop every CUI component the app never calls.
    app.link_gc_sections = true;

    // ---- CLI (headless; used by the E2E tests and as a scripting tool) ----
    const cli_mod = b.createModule(.{
        .root_source_file = b.path("src/cli.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    cli_mod.addImport("core", core_mod);
    const cli = b.addExecutable(.{ .name = "bwcui", .root_module = cli_mod });
    b.installArtifact(cli);
    const cli_step = b.step("cli", "Build only the bwcui CLI");
    cli_step.dependOn(&b.addInstallArtifact(cli, .{}).step);

    // ---- headless UI harness: the real UI code on the software renderer ----
    const harness_mod = b.createModule(.{
        .root_source_file = b.path("src/harness.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    harness_mod.addImport("core", core_mod);
    harness_mod.addImport("c", c_mod);
    harness_mod.addCSourceFile(.{ .file = b.path("src/platform/macos.m"), .flags = &shim_flags });
    addTouchId(harness_mod, touchid_obj, swift_lib);
    harness_mod.addCSourceFile(.{ .file = b.path("src/platform/memscan.m"), .flags = &shim_flags });
    harness_mod.addIncludePath(b.path("src/platform"));
    harness_mod.addIncludePath(b.path("vendor/cui/include"));
    addSdk(harness_mod, b, sdk_include, sdk_frameworks, sdk_lib);
    harness_mod.linkLibrary(cui_lib);
    linkFrameworks(harness_mod);
    const harness = b.addExecutable(.{ .name = "bwcui-harness", .root_module = harness_mod });
    b.installArtifact(harness);

    // ---- .app bundle ----
    const bundle = app_name ++ ".app/Contents/";
    const install_bin = b.addInstallFile(app.getEmittedBin(), bundle ++ "MacOS/" ++ app_name);
    const install_plist = b.addInstallFile(b.path("Resources/Info.plist"), bundle ++ "Info.plist");
    const install_icon = b.addInstallFile(b.path("Resources/AppIcon.icns"), bundle ++ "Resources/AppIcon.icns");
    const install_licenses = b.addInstallFile(b.path("vendor/cui/THIRD_PARTY.md"), bundle ++ "Resources/THIRD_PARTY.md");
    const sign = b.addSystemCommand(&.{
        "/usr/bin/codesign", "--force", "--sign", "-", "--options", "runtime",
        "--entitlements",
    });
    sign.addFileArg(b.path("Resources/entitlements.plist"));
    sign.addDirectoryArg(.{ .relative = .{ .base = .install_prefix, .sub_path = app_name ++ ".app" } });
    sign.step.dependOn(&install_bin.step);
    sign.step.dependOn(&install_plist.step);
    sign.step.dependOn(&install_icon.step);
    sign.step.dependOn(&install_licenses.step);
    b.getInstallStep().dependOn(&sign.step);

    const run = b.addSystemCommand(&.{"/usr/bin/open", "-W", "-n"});
    run.addDirectoryArg(.{ .relative = .{ .base = .install_prefix, .sub_path = app_name ++ ".app" } });
    run.step.dependOn(b.getInstallStep());
    b.step("run", "Build, sign and open the app").dependOn(&run.step);

    // ---- tests ----
    const test_mod = b.createModule(.{
        .root_source_file = b.path("src/core.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    addTrust(test_mod, b, zigstd_mod, sdk_include, sdk_frameworks, sdk_lib);
    test_mod.addImport("tls_fixtures", b.createModule(.{ .root_source_file = b.path("tests/fixtures/tls/fixtures.zig") }));
    const test_filters = b.option([]const []const u8, "test-filter", "Run only the unit tests whose names contain this") orelse &.{};
    const tests = b.addTest(.{ .root_module = test_mod, .filters = test_filters });
    const run_tests = b.addRunArtifact(tests);
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_tests.step);

    // the patched software renderer's per-buffer bookkeeping (C)
    const sw_test_mod = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true });
    sw_test_mod.addCSourceFile(.{ .file = b.path("tests/c/sw_targets.c"), .flags = &.{"-std=c99"} });
    sw_test_mod.addIncludePath(b.path("vendor/cui/include"));
    addSdk(sw_test_mod, b, sdk_include, sdk_frameworks, sdk_lib);
    sw_test_mod.linkLibrary(cui_lib);
    linkFrameworks(sw_test_mod);
    const sw_test = b.addExecutable(.{ .name = "sw-targets-test", .root_module = sw_test_mod });
    test_step.dependOn(&b.addRunArtifact(sw_test).step);
}

fn addSdk(m: *std.Build.Module, b: *std.Build, include: []const u8, frameworks: []const u8, lib: []const u8) void {
    _ = b;
    m.addSystemIncludePath(.{ .cwd_relative = include });
    m.addSystemFrameworkPath(.{ .cwd_relative = frameworks });
    // Zig 0.17 takes a sysroot only from the command line; the SDK's /usr/lib
    // re-exports (libobjc) are found through a library path instead.
    m.addLibraryPath(.{ .cwd_relative = lib });
}

/// Certificate trust for the HTTP client: the patched std clients plus the
/// Security.framework bridge they call (src/platform/trust.c).
fn addTrust(m: *std.Build.Module, b: *std.Build, zigstd: *std.Build.Module, include: []const u8, frameworks: []const u8, lib: []const u8) void {
    m.addImport("zigstd", zigstd);
    m.addCSourceFile(.{ .file = b.path("src/platform/trust.c"), .flags = &.{ "-std=c11", "-Wall", "-Wextra" } });
    m.addIncludePath(b.path("src/platform"));
    addSdk(m, b, include, frameworks, lib);
    m.linkFramework("Security", .{});
    m.linkFramework("CoreFoundation", .{});
}

/// The Swift object and what it needs: the Swift runtime (in the OS since
/// macOS 12.3, linked through the SDK's .tbd stubs), CryptoKit and
/// LocalAuthentication.
fn addTouchId(m: *std.Build.Module, obj: std.Build.LazyPath, swift_lib: []const u8) void {
    m.addObjectFile(obj);
    m.addLibraryPath(.{ .cwd_relative = swift_lib });
    m.linkSystemLibrary("swiftCore", .{});
    m.linkSystemLibrary("swiftFoundation", .{});
    // overlays the object autolinks (Zig's linker does not read Swift's
    // autolink entries); weak, as some are newer than macOS 13
    for ([_][]const u8{ "swiftObjectiveC", "swiftCoreFoundation", "swiftDispatch", "swiftIOKit", "swiftXPC", "swift_Builtin_float", "swiftos", "swiftDarwin" }) |l|
        m.linkSystemLibrary(l, .{ .weak = true });
    m.linkFramework("CryptoKit", .{});
    m.linkFramework("LocalAuthentication", .{});
    m.linkFramework("Security", .{});
}

fn linkFrameworks(m: *std.Build.Module) void {
    m.linkFramework("Foundation", .{});
    m.linkFramework("AppKit", .{});
    m.linkFramework("Carbon", .{}); // Secure Event Input
    m.linkFramework("AuthenticationServices", .{}); // WebAuthn / Duo browser session
    m.linkFramework("QuartzCore", .{});
    m.linkFramework("IOSurface", .{});
    m.linkFramework("CoreText", .{}); // emoji glyphs
    m.linkFramework("OpenGL", .{});
    m.linkSystemLibrary("objc", .{});
}
