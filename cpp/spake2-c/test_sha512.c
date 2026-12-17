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

// Test of the internal SHA-512 with the examples from NIST (FIPS 180-4).
// Compile it together with sha512.c:  cc -o test_sha512 test_sha512.c sha512.c

#include <stdio.h>
#include <string.h>

#include "sha512.h"

static int check(const char *name, const uint8_t *digest, const char *expected_hex) {
    char hex[2 * SPAKE2_SHA512_DIGEST_SIZE + 1];
    for (int i = 0; i < SPAKE2_SHA512_DIGEST_SIZE; i++) {
        snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    }
    if (strcmp(hex, expected_hex) != 0) {
        printf("SHA-512 %s: FAILED\n", name);
        return 1;
    }
    printf("SHA-512 %s: ok\n", name);
    return 0;
}

int main(void) {
    struct sha512_ctx ctx;
    uint8_t digest[SPAKE2_SHA512_DIGEST_SIZE];
    int failed = 0;

    // The empty message.
    spake2_sha512_init(&ctx);
    spake2_sha512_final(&ctx, digest);
    failed += check("empty", digest,
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
        "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");

    // "abc"
    spake2_sha512_init(&ctx);
    spake2_sha512_update(&ctx, "abc", 3);
    spake2_sha512_final(&ctx, digest);
    failed += check("abc", digest,
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");

    // The 112-byte message, which needs two blocks. It is given in two parts.
    const char *two_blocks =
        "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
        "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    spake2_sha512_init(&ctx);
    spake2_sha512_update(&ctx, two_blocks, 50);
    spake2_sha512_update(&ctx, two_blocks + 50, strlen(two_blocks) - 50);
    spake2_sha512_final(&ctx, digest);
    failed += check("two blocks", digest,
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
        "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909");

    // One million times the letter "a", given in parts of 1000 bytes.
    char part[1000];
    memset(part, 'a', sizeof(part));
    spake2_sha512_init(&ctx);
    for (int i = 0; i < 1000; i++) {
        spake2_sha512_update(&ctx, part, sizeof(part));
    }
    spake2_sha512_final(&ctx, digest);
    failed += check("one million a", digest,
        "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb"
        "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b");

    return failed != 0;
}
