/* A process that copies a secret and then quits must not leave it on the
 * pasteboard. Drives src/platform/macos.m in a real AppKit process on a
 * private named pasteboard (the user's clipboard is never touched):
 *
 *   quit_clipboard copy-then-quit <board>      copy, then -[NSApp terminate:]
 *   quit_clipboard copy-then-wait <board>      copy, then run until a signal
 *   quit_clipboard unsaved-then-wait <board>   the same with unsaved changes in the editor
 *   quit_clipboard read <board>                print the board's string or "(empty)"
 *   quit_clipboard copy-then-lock <board> <s>  copy (clear after s seconds, 0 = never), lock,
 *                                              print the board 0.5 s later
 *   quit_clipboard foreign-then-lock <board>   copy, another app copies, lock, print the board
 *   quit_clipboard guard-quit <board>          unsaved changes: Cmd-Q and the close button
 *                                              are refused (and reported); without them
 *                                              Cmd-Q quits
 */
#import <AppKit/AppKit.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "macos.h"

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc < 3) return 2;
        if (strcmp(argv[1], "read") == 0) {
            NSPasteboard *pb = [NSPasteboard pasteboardWithName:[NSString stringWithUTF8String:argv[2]]];
            NSString *s = [pb stringForType:NSPasteboardTypeString];
            printf("%s\n", s.length ? s.UTF8String : "(empty)");
            return 0;
        }
        [NSApplication sharedApplication];
        [NSApp finishLaunching];
        if (strcmp(argv[1], "guard-quit") == 0) {
            NSWindow *w = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 200, 100)
                                                      styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable
                                                        backing:NSBackingStoreBuffered defer:YES];
            w.releasedWhenClosed = NO;
            [w orderFront:nil];
            bwp_init((__bridge void *)w);
            bwp_set_unsaved(true);
            [NSApp terminate:nil];
            printf("after terminate: alive, blocked=%d\n", (bwp_take_events() & BWP_EV_CLOSE_BLOCKED) != 0);
            [w performClose:nil];
            printf("after close: visible=%d, blocked=%d\n", w.visible, (bwp_take_events() & BWP_EV_CLOSE_BLOCKED) != 0);
            bwp_set_unsaved(false);
            fflush(stdout);
            [NSApp terminate:nil];
            printf("not reached: terminate returned without unsaved changes\n");
            return 3;
        }
        bwp_init(NULL);
        bwp_clipboard_use(argv[2]);
        if (strcmp(argv[1], "copy-then-lock") == 0 || strcmp(argv[1], "foreign-then-lock") == 0) {
            const char *secret = "lock-test-s3cret";
            bwp_clipboard_set(secret, strlen(secret), true, argc > 3 ? atoi(argv[3]) : 30);
            if (argv[1][0] == 'f') {
                NSPasteboard *pb = [NSPasteboard pasteboardWithName:[NSString stringWithUTF8String:argv[2]]];
                [pb clearContents];
                [pb setString:@"copied by another app" forType:NSPasteboardTypeString];
            }
            bwp_clipboard_lock();
            [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.5]];
            NSString *s = [[NSPasteboard pasteboardWithName:[NSString stringWithUTF8String:argv[2]]] stringForType:NSPasteboardTypeString];
            printf("%s\n", s.length ? s.UTF8String : "(empty)");
            fflush(stdout);
            _exit(0); /* no quit path: only the lock may have cleared it */
        }
        const char *secret = "quit-test-s3cret";
        bwp_clipboard_set(secret, strlen(secret), true, 30);
        if (strcmp(argv[1], "unsaved-then-wait") == 0) bwp_set_unsaved(true);
        printf("copied\n");
        fflush(stdout);
        if (strcmp(argv[1], "copy-then-quit") == 0)
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 200 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
                [NSApp terminate:nil];
            });
        /* the app's own loop: CUI pumps events like this, not with -run */
        for (;;) {
            @autoreleasepool {
                NSEvent *e = [NSApp nextEventMatchingMask:NSEventMaskAny untilDate:[NSDate dateWithTimeIntervalSinceNow:0.1]
                                                   inMode:NSDefaultRunLoopMode dequeue:YES];
                if (e) [NSApp sendEvent:e];
            }
        }
    }
}
