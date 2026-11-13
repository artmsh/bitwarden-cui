/* Touch ID unlock, the Secure Enclave half (src/platform/touchid.swift). */
#ifndef BWCUI_TOUCHID_H
#define BWCUI_TOUCHID_H
#include <stddef.h>
#include <stdint.h>
enum { BWT_OK = 0, BWT_CANCELED = 1, BWT_LOCKOUT = 2, BWT_INVALID = 3, BWT_FAILED = 4 };
/* 1 when a Secure Enclave and (require_biometry) Touch ID with a finger are there. */
int32_t bwt_available(int32_t require_biometry);
/* A new enclave key: its blob (at most blob_cap bytes) and public key (65 bytes, X9.63). 0 or -1. */
int32_t bwt_enroll(int32_t require_biometry, uint8_t *blob, size_t blob_cap, size_t *blob_len, uint8_t *pub);
/* ECDH with peer (65 bytes) after Touch ID; 32 bytes to out. BWT_*. Blocks while the prompt is up. */
int32_t bwt_agree(const uint8_t *blob, size_t blob_len, const uint8_t *peer, const char *reason, uint8_t *out);
#endif
