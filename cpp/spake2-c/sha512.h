/*
 * Copyright (c) 2026, Davide TheZero
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
 * SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION
 * OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
 * CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

// C implementation of SHA-512 (FIPS 180-4). This header is only used internally.
//
// The code reads and writes bytes one at a time, so it gives the same result
// on little-endian and big-endian machines and has no alignment requirement.

#ifndef _SPAKE2_SHA512_H
#define _SPAKE2_SHA512_H 1

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__GNUC__) || defined(__clang__)
#define SPAKE2_INTERNAL __attribute__((visibility("hidden")))
#else
#define SPAKE2_INTERNAL
#endif

#define SPAKE2_SHA512_BLOCK_SIZE 128
#define SPAKE2_SHA512_DIGEST_SIZE 64

struct sha512_ctx {
  uint64_t state[8];
  // Number of bytes hashed until now.
  uint64_t total_len;
  // Bytes that do not yet make a full block.
  uint8_t buffer[SPAKE2_SHA512_BLOCK_SIZE];
  size_t buffer_len;
};

SPAKE2_INTERNAL void spake2_sha512_init(struct sha512_ctx *ctx);

// spake2_sha512_update adds |len| bytes at |data| to the hash. |data| can be
// NULL if |len| is zero.
SPAKE2_INTERNAL void spake2_sha512_update(struct sha512_ctx *ctx,
                                          const void *data, size_t len);

// spake2_sha512_final writes the 64-byte digest to |out| and erases |ctx|.
SPAKE2_INTERNAL void spake2_sha512_final(struct sha512_ctx *ctx,
                                         uint8_t out[SPAKE2_SHA512_DIGEST_SIZE]);

#ifdef __cplusplus
}
#endif

#endif  // _SPAKE2_SHA512_H
