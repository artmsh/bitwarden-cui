/* A process that copies a secret and then quits must not leave it on the
 * pasteboard. Drives src/platform/macos.m in a real AppKit process on a
 * private named pasteboard (the user's clipboard is never touched):
 *
 *   quit_clipboard copy-then-quit <board>      copy, then -[NSApp terminate:]
 *   quit_clipboard copy-then-wait <board>      copy, then run until a signal
 *   quit_clipboard read <board>                print the board's string or "(empty)"
 */
#import <AppKit/AppKit.h>
#include <stdio.h>
#include <string.h>
#include "macos.h"

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc != 3) return 2;
        if (strcmp(argv[1], "read") == 0) {
            NSPasteboard *pb = [NSPasteboard pasteboardWithName:[NSString stringWithUTF8String:argv[2]]];
            NSString *s = [pb stringForType:NSPasteboardTypeString];
            printf("%s\n", s.length ? s.UTF8String : "(empty)");
            return 0;
        }
        [NSApplication sharedApplication];
        [NSApp finishLaunching];
        bwp_init(NULL);
        bwp_clipboard_use(argv[2]);
        const char *secret = "quit-test-s3cret";
        bwp_clipboard_set(secret, strlen(secret), true, 30);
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
