/* Test-only: search this process's readable memory for a byte string.
 * The needle is passed masked (needle = masked ^ mask) so the scanner's own
 * arguments never hold it. */
#ifndef BWCUI_MEMSCAN_H
#define BWCUI_MEMSCAN_H
#include <stddef.h>
#include <stdint.h>
typedef struct memscan_hit { uint64_t addr; uint32_t tag; uint32_t prot; } memscan_hit;
int memscan(const unsigned char *masked, const unsigned char *mask, size_t n, memscan_hit *hits, int max_hits);
/* harness: drain queued AppKit events; hide from the Dock */
void harness_pump(void);
void harness_quiet(void);
/* harness: switch the process to time zone tz (TZ) and tell Foundation, as
 * a change in System Settings would */
void harness_set_timezone(const char *tz);
#endif
