#import <AppKit/AppKit.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdlib.h>
#include <time.h>
#include <string.h>
#include "memscan.h"

int memscan(const unsigned char *masked, const unsigned char *mask, size_t n, memscan_hit *hits, int max_hits) {
    if (n == 0) return 0;
    const size_t chunk = 1 << 20;
    unsigned char *buf = malloc(chunk + n);
    if (!buf) return -1;
    const mach_vm_address_t buf_lo = (mach_vm_address_t)buf, buf_hi = buf_lo + chunk + n;
    task_t task = mach_task_self();
    mach_vm_address_t addr = 0;
    mach_vm_size_t size = 0;
    natural_t depth = 0;
    int count = 0;
    for (;;) {
        vm_region_submap_info_data_64_t info;
        mach_msg_type_number_t cnt = VM_REGION_SUBMAP_INFO_COUNT_64;
        if (mach_vm_region_recurse(task, &addr, &size, &depth, (vm_region_recurse_info_t)&info, &cnt) != KERN_SUCCESS) break;
        if (info.is_submap) { depth++; continue; }
        /* a region that could never be made writable (max protection) holds
           only file contents (dyld shared cache, mapped binaries), never
           data this process produced: skipping it keeps a scan to seconds */
        if ((info.protection & VM_PROT_READ) && (info.max_protection & VM_PROT_WRITE)) {
            for (mach_vm_size_t off = 0; off < size; off += chunk) {
                mach_vm_address_t a = addr + off;
                mach_vm_size_t want = size - off < chunk + n - 1 ? size - off : chunk + n - 1;
                if (a < buf_hi && a + want > buf_lo) continue; /* our own copy buffer */
                mach_vm_size_t got = 0;
                if (mach_vm_read_overwrite(task, a, want, (mach_vm_address_t)buf, &got) != KERN_SUCCESS) continue;
                const unsigned char first = masked[0] ^ mask[0];
                for (mach_vm_size_t i = 0; i + n <= got && i < chunk; i++) {
                    const unsigned char *p = memchr(buf + i, first, (got < chunk ? got : chunk) - i);
                    if (!p) break;
                    i = (mach_vm_size_t)(p - buf);
                    if (i + n > got) break;
                    size_t k = 1;
                    while (k < n && buf[i + k] == (unsigned char)(masked[k] ^ mask[k])) k++;
                    if (k == n) {
                        if (count < max_hits) { hits[count].addr = a + i; hits[count].tag = info.user_tag; hits[count].prot = info.protection; }
                        count++;
                    }
                }
            }
        }
        addr += size;
    }
    volatile unsigned char *v = buf;
    for (size_t i = 0; i < chunk + n; i++) v[i] = 0;
    free(buf);
    return count;
}

void harness_pump(void) {
    @autoreleasepool {
        NSEvent *e;
        while ((e = [NSApp nextEventMatchingMask:NSEventMaskAny untilDate:[NSDate distantPast] inMode:NSDefaultRunLoopMode dequeue:YES]))
            [NSApp sendEvent:e];
    }
}

void harness_quiet(void) {
    [NSApp setActivationPolicy:NSApplicationActivationPolicyProhibited];
}

void harness_set_timezone(const char *tz) {
    setenv("TZ", tz, 1);
    tzset();
    [NSTimeZone resetSystemTimeZone];
    [[NSNotificationCenter defaultCenter] postNotificationName:NSSystemTimeZoneDidChangeNotification object:nil];
}
