#import <AppKit/AppKit.h>
#import <AuthenticationServices/AuthenticationServices.h>
#import <Carbon/Carbon.h>
#import <CoreText/CoreText.h>
#include <fcntl.h>
#include <signal.h>
#include <stdatomic.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <string.h>
#include "macos.h"

static void wipe(void *p, size_t n) {
    static void *(*const volatile set)(void *, int, size_t) = memset;
    if (p && n) set(p, 0, n);
}

/* ---------------- window, notifications ---------------- */

static NSWindow *g_window;
static _Atomic uint32_t g_events;
/* built for the locale and time zone of the moment; dropped when either
 * changes (BWPObserver clockChanged:) */
static NSDateFormatter *g_date_fmt;

@interface BWPObserver : NSObject <ASWebAuthenticationPresentationContextProviding>
@end
@implementation BWPObserver
- (void)note:(uint32_t)ev { atomic_fetch_or(&g_events, ev); bwp_wake(); }
- (void)willSleep:(NSNotification *)n { (void)n; [self note:BWP_EV_SLEEP]; }
- (void)screenLocked:(NSNotification *)n { (void)n; [self note:BWP_EV_SCREEN_LOCKED]; }
- (void)sessionResigned:(NSNotification *)n { (void)n; [self note:BWP_EV_SESSION_RESIGNED]; }
- (void)resignedKey:(NSNotification *)n { (void)n; bwp_secure_input(false); }
- (void)becameKey:(NSNotification *)n { (void)n; [self note:BWP_EV_FOCUSED]; }
/* Quit (Cmd-Q, the Dock, a quit Apple event at logout) goes through
 * -[NSApplication terminate:], which exits without returning to the app's
 * own shutdown: clear a copied secret here. */
- (void)willTerminate:(NSNotification *)n { (void)n; bwp_shutdown(); }
- (ASPresentationAnchor)presentationAnchorForWebAuthenticationSession:(ASWebAuthenticationSession *)s {
    (void)s;
    return g_window;
}
@end

@implementation BWPObserver (Clock)
- (void)clockChanged:(NSNotification *)n {
    (void)n;
    [NSTimeZone resetSystemTimeZone];
    g_date_fmt = nil;
    bwp_wake();
}
@end

static BWPObserver *g_observer;
static _Atomic bool g_unsaved;
/* a termination signal arrived: it ends the app whatever the editor holds */
static _Atomic bool g_signaled;

void bwp_set_unsaved(bool unsaved) { atomic_store(&g_unsaved, unsaved); }
bool bwp_unsaved(void) { return atomic_load(&g_unsaved); }

static bool refuse_close(void) {
    if (!atomic_load(&g_unsaved)) return false;
    atomic_fetch_or(&g_events, BWP_EV_CLOSE_BLOCKED);
    bwp_wake();
    return true;
}

/* NSApp's delegate (CUI sets none): quit asks first. */
@interface BWPAppDelegate : NSObject <NSApplicationDelegate>
@end
@implementation BWPAppDelegate
- (NSApplicationTerminateReply)applicationShouldTerminate:(NSApplication *)app {
    (void)app;
    /* a logout or shutdown is not ours to stop */
    NSAppleEventDescriptor *ev = [[NSAppleEventManager sharedAppleEventManager] currentAppleEvent];
    NSAppleEventDescriptor *why = [ev attributeDescriptorForKeyword:kAEQuitReason];
    if (why || atomic_load(&g_signaled)) return NSTerminateNow;
    return refuse_close() ? NSTerminateCancel : NSTerminateNow;
}
@end

/* Stands in front of the window's own delegate (CUI's), which gets every
 * message except the close question while there are unsaved changes. */
@interface BWPWindowGuard : NSObject <NSWindowDelegate>
@property(strong) id inner;
@end
@implementation BWPWindowGuard
- (BOOL)respondsToSelector:(SEL)sel { return [super respondsToSelector:sel] || [self.inner respondsToSelector:sel]; }
- (id)forwardingTargetForSelector:(SEL)sel { return self.inner; }
- (BOOL)windowShouldClose:(NSWindow *)w {
    if (refuse_close()) return NO;
    return [self.inner respondsToSelector:_cmd] ? [self.inner windowShouldClose:w] : YES;
}
@end

static BWPAppDelegate *g_app_delegate;
static BWPWindowGuard *g_window_guard;

void bwp_init(void *nswindow) {
    g_window = (__bridge NSWindow *)nswindow;
    if (g_window && !g_window_guard) {
        g_window_guard = [BWPWindowGuard new];
        g_window_guard.inner = g_window.delegate;
        g_window.delegate = g_window_guard;
    }
    if (!g_app_delegate && NSApp && !NSApp.delegate) {
        g_app_delegate = [BWPAppDelegate new];
        NSApp.delegate = g_app_delegate;
    }
    if (g_observer) return;
    g_observer = [BWPObserver new];
    NSNotificationCenter *ws = [[NSWorkspace sharedWorkspace] notificationCenter];
    [ws addObserver:g_observer selector:@selector(willSleep:) name:NSWorkspaceWillSleepNotification object:nil];
    [ws addObserver:g_observer selector:@selector(sessionResigned:) name:NSWorkspaceSessionDidResignActiveNotification object:nil];
    [[NSDistributedNotificationCenter defaultCenter] addObserver:g_observer selector:@selector(screenLocked:)
                                                            name:@"com.apple.screenIsLocked" object:nil];
    NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
    [nc addObserver:g_observer selector:@selector(resignedKey:) name:NSWindowDidResignKeyNotification object:g_window];
    [nc addObserver:g_observer selector:@selector(resignedKey:) name:NSApplicationDidResignActiveNotification object:nil];
    [nc addObserver:g_observer selector:@selector(willTerminate:) name:NSApplicationWillTerminateNotification object:nil];
    [nc addObserver:g_observer selector:@selector(becameKey:) name:NSWindowDidBecomeKeyNotification object:g_window];
    [nc addObserver:g_observer selector:@selector(clockChanged:) name:NSSystemTimeZoneDidChangeNotification object:nil];
    [nc addObserver:g_observer selector:@selector(clockChanged:) name:NSCurrentLocaleDidChangeNotification object:nil];
    /* SIGTERM, SIGINT and SIGHUP take the same way out instead of killing
     * the process with a secret still on the pasteboard. Unsaved changes do
     * not stop them: whoever sends one wants the app gone (and would follow
     * with SIGKILL, which leaves the secret behind). */
    static dispatch_source_t sigs[3];
    const int nums[3] = { SIGTERM, SIGINT, SIGHUP };
    for (int i = 0; i < 3; i++) {
        signal(nums[i], SIG_IGN);
        sigs[i] = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, (uintptr_t)nums[i], 0, dispatch_get_main_queue());
        dispatch_source_set_event_handler(sigs[i], ^{
            atomic_store(&g_signaled, true);
            [NSApp terminate:nil];
        });
        dispatch_resume(sigs[i]);
    }
}

uint32_t bwp_take_events(void) { return atomic_exchange(&g_events, 0); }

static int g_force_key = -1;
bool bwp_window_key(void) {
    if (g_force_key >= 0) return g_force_key == 1;
    return g_window && [g_window isKeyWindow];
}
void bwp_test_post_events(uint32_t ev) { atomic_fetch_or(&g_events, ev); }
void bwp_test_force_key(int key) { g_force_key = key; }

/* ---------------- dates ---------------- */


size_t bwp_format_date(const char *iso, size_t len, char *buf, size_t cap) {
    if (cap == 0) return 0;
    buf[0] = 0;
    char tmp[40];
    if (len < 19 || len >= sizeof tmp) return 0;
    memcpy(tmp, iso, len);
    tmp[len] = 0;
    struct tm t = {0};
    int n = 0;
    if (sscanf(tmp, "%4d-%2d-%2dT%2d:%2d:%2d%n", &t.tm_year, &t.tm_mon, &t.tm_mday, &t.tm_hour, &t.tm_min, &t.tm_sec, &n) != 6 || n != 19)
        return 0;
    t.tm_year -= 1900;
    t.tm_mon -= 1;
    time_t secs = timegm(&t);
    @autoreleasepool {
        if (!g_date_fmt) {
            g_date_fmt = [[NSDateFormatter alloc] init];
            g_date_fmt.locale = [NSLocale currentLocale];
            g_date_fmt.timeZone = [NSTimeZone systemTimeZone];
            g_date_fmt.dateStyle = NSDateFormatterMediumStyle;
            g_date_fmt.timeStyle = NSDateFormatterShortStyle;
        }
        NSString *s = [g_date_fmt stringFromDate:[NSDate dateWithTimeIntervalSince1970:(NSTimeInterval)secs]];
        if (![s getCString:buf maxLength:cap encoding:NSUTF8StringEncoding]) return 0;
    }
    return strlen(buf);
}

void bwp_wake(void) {
    /* NSApplication -postEvent:atStart: may be called from any thread */
    NSEvent *e = [NSEvent otherEventWithType:NSEventTypeApplicationDefined location:NSZeroPoint modifierFlags:0
                                   timestamp:0 windowNumber:0 context:nil subtype:0 data1:0 data2:0];
    [NSApp postEvent:e atStart:NO];
}

/* ---------------- secure event input ---------------- */

static bool g_secure;

void bwp_secure_input(bool on) {
    /* only while our window has the keyboard: secure input is system-wide */
    on = on && g_window && g_window.isKeyWindow && NSApp.isActive;
    if (on == g_secure) return;
    g_secure = on;
    if (on) EnableSecureEventInput();
    else DisableSecureEventInput();
}

/* ---------------- cursor (the CUI backend's is private) ---------------- */

void bwp_set_cursor(int c) {
    static int current = -1;
    if (c == current) return;
    current = c;
    NSCursor *cur = [NSCursor arrowCursor];
    switch (c) {   /* cui_cursor */
    case 1: cur = [NSCursor pointingHandCursor]; break;
    case 2: cur = [NSCursor IBeamCursor]; break;
    case 3: cur = [NSCursor resizeLeftRightCursor]; break;
    case 4: cur = [NSCursor resizeUpDownCursor]; break;
    case 5: cur = [NSCursor openHandCursor]; break;
    case 6: cur = [NSCursor operationNotAllowedCursor]; break;
    default: break;
    }
    [cur set];
}

/* ---------------- clipboard ---------------- */

static NSInteger g_clear_change = -1;   /* changeCount our secret was written at */
static NSInteger g_secret_change = -1;  /* the last secret we wrote, any delay */
static char *g_paste;                   /* last bwp_clipboard_get copy */
static size_t g_paste_len;

static NSPasteboard *g_board;           /* the test harness's private board; nil = general */

static NSPasteboard *board(void) { return g_board ? g_board : [NSPasteboard generalPasteboard]; }

void bwp_clipboard_use(const char *name) {
    @autoreleasepool { g_board = name ? [NSPasteboard pasteboardWithName:[NSString stringWithUTF8String:name]] : nil; }
}

bool bwp_clipboard_concealed(void) {
    @autoreleasepool { return [board().types containsObject:@"org.nspasteboard.ConcealedType"]; }
}

static void clear_if_ours(NSInteger change) {
    NSPasteboard *pb = board();
    if (change >= 0 && pb.changeCount == change) [pb clearContents];
    if (g_clear_change == change) g_clear_change = -1;
}

void bwp_clipboard_set(const char *utf8, size_t len, bool secret, int clear_after_seconds) {
    @autoreleasepool {
        NSPasteboard *pb = board();
        NSString *s = [[NSString alloc] initWithBytes:utf8 length:len encoding:NSUTF8StringEncoding];
        if (!s) return;
        NSString *concealed = @"org.nspasteboard.ConcealedType";
        if (secret) {
            [pb declareTypes:@[ NSPasteboardTypeString, concealed ] owner:nil];
            [pb setData:[NSData data] forType:concealed];
        } else {
            [pb declareTypes:@[ NSPasteboardTypeString ] owner:nil];
        }
        [pb setString:s forType:NSPasteboardTypeString];
        g_secret_change = secret ? pb.changeCount : -1;
        if (secret && clear_after_seconds > 0) {
            NSInteger change = pb.changeCount;
            g_clear_change = change;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)clear_after_seconds * NSEC_PER_SEC),
                           dispatch_get_main_queue(), ^{ clear_if_ours(change); });
        }
    }
}

void bwp_clipboard_forget(void) {
    if (g_paste) { wipe(g_paste, g_paste_len); free(g_paste); }
    g_paste = NULL;
    g_paste_len = 0;
}

void bwp_clipboard_lock(void) {
    @autoreleasepool {
        if (g_secret_change >= 0) clear_if_ours(g_secret_change);
        g_secret_change = -1;
    }
    bwp_clipboard_forget();
}

const char *bwp_clipboard_get(void) {
    bwp_clipboard_forget();
    @autoreleasepool {
        NSString *s = [board() stringForType:NSPasteboardTypeString];
        if (!s) return NULL;
        const char *u = s.UTF8String;
        if (!u) return NULL;
        g_paste_len = strlen(u);
        g_paste = malloc(g_paste_len + 1);
        if (!g_paste) { g_paste_len = 0; return NULL; }
        memcpy(g_paste, u, g_paste_len + 1);
    }
    return g_paste;
}

/* ---------------- browser session ---------------- */

static ASWebAuthenticationSession *g_session;
static _Atomic int g_web_state;
static char *g_web_result;

static void web_finish(int state, NSString *text) {
    @synchronized(g_observer) {
        free(g_web_result);
        g_web_result = text ? strdup(text.UTF8String) : NULL;
        atomic_store(&g_web_state, state);
    }
    bwp_wake();
}

bool bwp_web_auth_start(const char *url, const char *scheme, bool ephemeral) {
    if (!g_observer || atomic_load(&g_web_state) == BWP_WEB_PENDING) return false;
    NSURL *u = [NSURL URLWithString:[NSString stringWithUTF8String:url]];
    if (!u) return false;
    NSString *sch = [NSString stringWithUTF8String:scheme];
    void (^done)(NSURL *, NSError *) = ^(NSURL *cb, NSError *err) {
        g_session = nil;
        if (cb) web_finish(BWP_WEB_DONE, cb.absoluteString);
        else if (err.domain == ASWebAuthenticationSessionErrorDomain && err.code == ASWebAuthenticationSessionErrorCodeCanceledLogin)
            web_finish(BWP_WEB_CANCELED, nil);
        else web_finish(BWP_WEB_FAILED, err.localizedDescription ?: @"The browser session failed.");
    };
    ASWebAuthenticationSession *s;
    if (@available(macOS 14.4, *)) {
        s = [[ASWebAuthenticationSession alloc] initWithURL:u
                                                   callback:[ASWebAuthenticationSessionCallback callbackWithCustomScheme:sch]
                                          completionHandler:done];
    } else {
        s = [[ASWebAuthenticationSession alloc] initWithURL:u callbackURLScheme:sch completionHandler:done];
    }
    s.presentationContextProvider = g_observer;
    s.prefersEphemeralWebBrowserSession = ephemeral;
    atomic_store(&g_web_state, BWP_WEB_PENDING);
    g_session = s;
    if (![s start]) {
        g_session = nil;
        atomic_store(&g_web_state, BWP_WEB_FAILED);
        return false;
    }
    return true;
}

int bwp_web_auth_poll(char *buf, size_t cap) {
    int st = atomic_load(&g_web_state);
    if (st == BWP_WEB_IDLE || st == BWP_WEB_PENDING) return st;
    @synchronized(g_observer) {
        if (buf && cap) {
            size_t n = g_web_result ? strlen(g_web_result) : 0;
            if (n >= cap) n = cap - 1;
            if (n) memcpy(buf, g_web_result, n);
            buf[n] = 0;
        }
        if (g_web_result) { wipe(g_web_result, strlen(g_web_result)); free(g_web_result); }
        g_web_result = NULL;
        atomic_store(&g_web_state, BWP_WEB_IDLE);
    }
    return st;
}

void bwp_web_auth_cancel(void) {
    if (g_session) [g_session cancel];
}

void bwp_open_url(const char *url) {
    NSURL *u = [NSURL URLWithString:[NSString stringWithUTF8String:url]];
    if (u) [[NSWorkspace sharedWorkspace] openURL:u];
}

void bwp_shutdown(void) {
    bwp_secure_input(false);
    if (g_clear_change >= 0) clear_if_ours(g_clear_change);
    bwp_clipboard_forget();
}

/* ---------------- glyphs ---------------- */

bool bwp_draw_emoji(const char *utf8, int len, int px, unsigned char *rgba) {
    if (!utf8 || len <= 0 || px <= 0 || !rgba) return false;
    @autoreleasepool {
        NSString *s = [[NSString alloc] initWithBytes:utf8 length:(NSUInteger)len encoding:NSUTF8StringEncoding];
        if (!s) return false;
        CTFontRef font = CTFontCreateWithName(CFSTR("AppleColorEmoji"), px * 0.84, NULL);
        if (!font) return false;
        NSAttributedString *as = [[NSAttributedString alloc] initWithString:s attributes:@{ (id)kCTFontAttributeName : (__bridge id)font }];
        CTLineRef line = CTLineCreateWithAttributedString((__bridge CFAttributedStringRef)as);
        memset(rgba, 0, (size_t)px * (size_t)px * 4);
        CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
        CGContextRef ctx = CGBitmapContextCreate(rgba, (size_t)px, (size_t)px, 8, (size_t)px * 4, cs,
                                                 kCGImageAlphaPremultipliedLast | kCGBitmapByteOrder32Big);
        bool ok = ctx != NULL;
        if (ok) {
            CGFloat ascent = 0, descent = 0;
            double w = CTLineGetTypographicBounds(line, &ascent, &descent, NULL);
            CGContextSetTextPosition(ctx, (px - w) / 2, descent + (px - ascent - descent) / 2);
            CTLineDraw(line, ctx);
            CGContextRelease(ctx);
            /* premultiplied -> straight alpha */
            for (size_t i = 0; i < (size_t)px * (size_t)px; i++) {
                unsigned a = rgba[i * 4 + 3];
                if (a == 0 || a == 255) continue;
                for (int k = 0; k < 3; k++) {
                    unsigned v = rgba[i * 4 + k] * 255u / a;
                    rgba[i * 4 + k] = (unsigned char)(v > 255 ? 255 : v);
                }
            }
        }
        CGColorSpaceRelease(cs);
        CFRelease(line);
        CFRelease(font);
        return ok;
    }
}

bwp_mapped bwp_map_font(const char *path) {
    bwp_mapped m = { NULL, 0 };
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return m;
    struct stat st;
    if (fstat(fd, &st) == 0 && st.st_size > 0) {
        void *p = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
        if (p != MAP_FAILED) { m.data = p; m.size = (size_t)st.st_size; }
    }
    close(fd);
    return m;
}
