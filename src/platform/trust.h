#pragma once
#include <stddef.h>

/* 1 when macOS trusts the chain (DER, as the server sent it) for `host`;
 * else 0 and `why` holds macOS's reason. at_unix > 0 evaluates at that time
 * (tests); 0 means now. Blocks: may fetch intermediates or revocation data,
 * so call it off the main thread of a GUI. */
int bwp_trust_evaluate(const unsigned char *const *certs, const size_t *lens, size_t n,
                       const char *host, size_t host_len, double at_unix,
                       char *why, size_t why_cap);
