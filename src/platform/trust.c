/* Server certificates are judged by macOS: SecTrustEvaluateWithError with an
 * SSL server policy for the host name, on the chain exactly as the server
 * sent it. That is the check Safari and every URLSession client get: user,
 * admin and system trust settings (including "Never Trust"), the login and
 * System keychains, Apple's own CA and certificate requirements, fetching
 * missing intermediates. Certificates are public data; nothing here touches
 * a secret. */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stddef.h>
#include "trust.h"

static void say(char *why, size_t cap, const char *s) {
    if (!cap) return;
    size_t i = 0;
    for (; s[i] && i + 1 < cap; i++) why[i] = s[i];
    why[i] = 0;
}

int bwp_trust_evaluate(const unsigned char *const *certs, const size_t *lens, size_t n,
                       const char *host, size_t host_len, double at_unix,
                       char *why, size_t why_cap) {
    int ok = 0;
    CFMutableArrayRef chain = NULL;
    CFStringRef name = NULL;
    SecPolicyRef policy = NULL;
    SecTrustRef trust = NULL;
    CFDateRef date = NULL;
    CFErrorRef err = NULL;
    say(why, why_cap, "");
    if (n == 0 || host_len == 0) { say(why, why_cap, "no certificate or no host name"); goto out; }

    chain = CFArrayCreateMutable(NULL, (CFIndex)n, &kCFTypeArrayCallBacks);
    if (!chain) goto out;
    for (size_t i = 0; i < n; i++) {
        CFDataRef der = CFDataCreate(NULL, certs[i], (CFIndex)lens[i]);
        if (!der) goto out;
        SecCertificateRef c = SecCertificateCreateWithData(NULL, der);
        CFRelease(der);
        if (!c) { say(why, why_cap, "the server sent a certificate macOS cannot read"); goto out; }
        CFArrayAppendValue(chain, c);
        CFRelease(c);
    }
    name = CFStringCreateWithBytes(NULL, (const UInt8 *)host, (CFIndex)host_len, kCFStringEncodingUTF8, false);
    if (!name) goto out;
    policy = SecPolicyCreateSSL(true, name);
    if (!policy) goto out;
    if (SecTrustCreateWithCertificates(chain, policy, &trust) != errSecSuccess || !trust) goto out;
    if (at_unix > 0) { /* tests only: evaluate at a fixed time */
        date = CFDateCreate(NULL, at_unix - kCFAbsoluteTimeIntervalSince1970);
        if (!date || SecTrustSetVerifyDate(trust, date) != errSecSuccess) goto out;
    }
    if (SecTrustEvaluateWithError(trust, &err)) {
        ok = 1;
    } else if (err && why_cap) {
        CFStringRef d = CFErrorCopyDescription(err);
        if (d) {
            CFIndex used = 0;
            CFStringGetBytes(d, CFRangeMake(0, CFStringGetLength(d)), kCFStringEncodingUTF8, '?', false,
                             (UInt8 *)why, (CFIndex)why_cap - 1, &used);
            why[used] = 0;
            CFRelease(d);
        }
    }
out:
    if (!ok && why_cap && !why[0]) say(why, why_cap, "macOS could not evaluate the certificate");
    if (err) CFRelease(err);
    if (date) CFRelease(date);
    if (trust) CFRelease(trust);
    if (policy) CFRelease(policy);
    if (name) CFRelease(name);
    if (chain) CFRelease(chain);
    return ok;
}
