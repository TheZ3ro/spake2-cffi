/*
 * Copyright 2022 Muntashir Al-Islam
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <spake2/spake2.h>

static const uint8_t kPassword[70] = {
    0x35, 0x39, 0x32, 0x37, 0x38, 0x31, 0xe6, 0x3d, 0xd9, 0x59, 0x65, 0x1c,
    0x21, 0x16, 0x00, 0xf3, 0xb6, 0x56, 0x1d, 0x0b, 0x9d, 0x90, 0xaf, 0x09,
    0xd0, 0xa4, 0xa4, 0x53, 0xee, 0x20, 0x59, 0xa4, 0x80, 0xcc, 0x7c, 0x5a,
    0x94, 0xd4, 0xd4, 0x89, 0x33, 0xf9, 0xff, 0xf5, 0xfe, 0x43, 0x31, 0x7d,
    0x52, 0xfa, 0x7b, 0xff, 0x8f, 0x8b, 0xc4, 0xf3, 0x48, 0x8b, 0x80, 0x07,
    0x33, 0x0f, 0xec, 0x7c, 0x7e, 0xdc, 0x91, 0xc2, 0x0e, 0x5d,
};

static const uint8_t kClientName[] = "adb pair client";
static const uint8_t kServerName[] = "adb pair server";

int hexify(const uint8_t *in, size_t in_size, char *out, size_t out_size) {
    if (in_size == 0 || out_size == 0) return 0;

    char map[16+1] = "0123456789ABCDEF";

    int bytes_written = 0;
    size_t i = 0;
    while(i < in_size && (i*2 + (2+1)) <= out_size)
    {
        uint8_t high_nibble = (in[i] & 0xF0) >> 4;
        *out = map[high_nibble];
        out++;

        uint8_t low_nibble = in[i] & 0x0F;
        *out = map[low_nibble];
        out++;

        i++;

        bytes_written += 2;
    }
    *out = '\0';

    return bytes_written;
}

// Known answers for kPassword, kClientName and kServerName when the random
// bytes of Alice are 0, 1, ... 63 and the random bytes of Bob are 64, 65, ...
// 127. They come from a second, independent implementation of the protocol
// (tests/reference_spake2.py in spake2-cffi), not from this library.
static const uint8_t kKatAliceMsg[32] = {
    0x8e, 0x28, 0x69, 0xae, 0x2f, 0x9f, 0x59, 0xb3, 0xe6, 0x44, 0x41,
    0x4a, 0x91, 0x29, 0x64, 0x6c, 0xfd, 0x5e, 0xf6, 0x14, 0xa1, 0x83,
    0x64, 0x26, 0x1c, 0x22, 0xde, 0x4c, 0x9a, 0xbe, 0xff, 0x81,
};
static const uint8_t kKatBobMsg[32] = {
    0x1d, 0xd8, 0x1a, 0xae, 0xfe, 0xfa, 0xd6, 0xa3, 0xd4, 0x6a, 0x7e,
    0x7b, 0x69, 0xd9, 0x3c, 0xc8, 0xe8, 0x82, 0xcc, 0x9c, 0x65, 0x99,
    0x56, 0xb1, 0x93, 0xd6, 0x8d, 0xa5, 0xbb, 0x24, 0xe6, 0xe9,
};
static const uint8_t kKatKey[64] = {
    0x48, 0xfa, 0x9d, 0x9c, 0x0d, 0x80, 0xc3, 0xd1, 0x89, 0x89, 0xfa,
    0xcc, 0x8e, 0x62, 0xc6, 0x49, 0x4e, 0x8e, 0xce, 0xc3, 0x3a, 0x11,
    0x04, 0x45, 0xcd, 0x94, 0x08, 0xfd, 0xae, 0xb4, 0x10, 0x6a, 0xfd,
    0xbb, 0xb3, 0x68, 0xf2, 0x7a, 0x3e, 0x9d, 0x74, 0x75, 0xf5, 0x9d,
    0x27, 0xc7, 0xa3, 0x1c, 0x5a, 0x9e, 0x59, 0x40, 0xa4, 0xb8, 0x7b,
    0x83, 0x57, 0xb5, 0xa0, 0x91, 0x0d, 0xe0, 0x63, 0x9c,
};

// known_answer_test returns 0 if the library gives the known answers.
static int known_answer_test(void) {
    uint8_t aRandom[SPAKE2_RANDOM_SIZE], bRandom[SPAKE2_RANDOM_SIZE];
    uint8_t aMsg[SPAKE2_MAX_MSG_SIZE], bMsg[SPAKE2_MAX_MSG_SIZE];
    uint8_t aKey[SPAKE2_MAX_KEY_SIZE], bKey[SPAKE2_MAX_KEY_SIZE];
    size_t aMsgLen = 0, bMsgLen = 0, aKeyLen = 0, bKeyLen = 0;
    int ok = 1;

    for (int i = 0; i < SPAKE2_RANDOM_SIZE; i++) {
        aRandom[i] = (uint8_t) i;
        bRandom[i] = (uint8_t) (i + SPAKE2_RANDOM_SIZE);
    }

    struct spake2_ctx_st *alice = SPAKE2_CTX_new(spake2_role_alice, kClientName, sizeof(kClientName), kServerName, sizeof(kServerName));
    struct spake2_ctx_st *bob = SPAKE2_CTX_new(spake2_role_bob, kServerName, sizeof(kServerName), kClientName, sizeof(kClientName));
    if (alice == NULL || bob == NULL) {
        SPAKE2_CTX_free(alice);
        SPAKE2_CTX_free(bob);
        return 1;
    }

    ok &= SPAKE2_generate_msg(alice, aMsg, &aMsgLen, sizeof(aMsg), kPassword, sizeof(kPassword), aRandom, sizeof(aRandom));
    ok &= SPAKE2_generate_msg(bob, bMsg, &bMsgLen, sizeof(bMsg), kPassword, sizeof(kPassword), bRandom, sizeof(bRandom));
    ok &= aMsgLen == sizeof(kKatAliceMsg) && memcmp(aMsg, kKatAliceMsg, sizeof(kKatAliceMsg)) == 0;
    ok &= bMsgLen == sizeof(kKatBobMsg) && memcmp(bMsg, kKatBobMsg, sizeof(kKatBobMsg)) == 0;
    if (ok) {
        ok &= SPAKE2_process_msg(alice, aKey, &aKeyLen, sizeof(aKey), bMsg, bMsgLen);
        ok &= SPAKE2_process_msg(bob, bKey, &bKeyLen, sizeof(bKey), aMsg, aMsgLen);
        ok &= aKeyLen == sizeof(kKatKey) && memcmp(aKey, kKatKey, sizeof(kKatKey)) == 0;
        ok &= bKeyLen == sizeof(kKatKey) && memcmp(bKey, kKatKey, sizeof(kKatKey)) == 0;
    }

    SPAKE2_CTX_free(alice);
    SPAKE2_CTX_free(bob);
    return ok ? 0 : 1;
}

int main() {
    if (known_answer_test() != 0) {
        printf("Known-answer test failed.\n");
        return 1;
    }
    printf("Known-answer test passed.\n");

    char output[300];

    // Get the random bytes from the operating system. Never use rand().
    uint8_t aRandom[SPAKE2_RANDOM_SIZE];
    uint8_t bRandom[SPAKE2_RANDOM_SIZE];
    FILE *urandom = fopen("/dev/urandom", "rb");
    if (urandom == NULL ||
        fread(aRandom, 1, sizeof(aRandom), urandom) != sizeof(aRandom) ||
        fread(bRandom, 1, sizeof(bRandom), urandom) != sizeof(bRandom)) {
        printf("Unable to read random bytes.");
        return 1;
    }
    fclose(urandom);

    struct spake2_ctx_st *alice = SPAKE2_CTX_new(spake2_role_alice, kClientName, sizeof(kClientName), kServerName, sizeof(kServerName));
    struct spake2_ctx_st *bob = SPAKE2_CTX_new(spake2_role_bob, kServerName, sizeof(kServerName), kClientName, sizeof(kClientName));
    if (alice == NULL || bob == NULL) {
        printf("Unable to create a SPAKE2 context.");
        return 1;
    }

    uint8_t aMessage[SPAKE2_MAX_MSG_SIZE];
    uint8_t bMessage[SPAKE2_MAX_MSG_SIZE];
    size_t aMsgSize;
    size_t bMsgSize;

    int status = SPAKE2_generate_msg(alice, aMessage, &aMsgSize, SPAKE2_MAX_MSG_SIZE, kPassword, sizeof(kPassword), aRandom, sizeof(aRandom));
    status += SPAKE2_generate_msg(bob, bMessage, &bMsgSize, SPAKE2_MAX_MSG_SIZE, kPassword, sizeof(kPassword), bRandom, sizeof(bRandom));

    if (status != 2 || aMsgSize == 0 || bMsgSize == 0) {
        printf("Unable to generate the SPAKE2 public key.");
        return 1;
    }

    hexify(aMessage, SPAKE2_MAX_MSG_SIZE, output, 65);
    printf("ALICE(%zu) ==> %s\n", aMsgSize, output);
    hexify(bMessage, SPAKE2_MAX_MSG_SIZE, output, 65);
    printf("BOB(%zu)   ==> %s\n", bMsgSize, output);

    size_t aKeyLen = 0;
    uint8_t aKey[SPAKE2_MAX_KEY_SIZE];
    status = SPAKE2_process_msg(alice, aKey, &aKeyLen, sizeof(aKey), (uint8_t *) bMessage, bMsgSize);

    size_t bKeyLen = 0;
    uint8_t bKey[SPAKE2_MAX_KEY_SIZE];
    status += SPAKE2_process_msg(bob, bKey, &bKeyLen, sizeof(bKey), (uint8_t *) aMessage, aMsgSize);

    if (status != 2) {
        printf("Unable to process their public key");
        return 1;
    }

    hexify(aKey, SPAKE2_MAX_KEY_SIZE, output, 129);
    printf("ALICE(%zu) <== %s\n", aKeyLen, output);
    hexify(bKey, SPAKE2_MAX_KEY_SIZE, output, 129);
    printf("BOB(%zu)   <== %s\n", bKeyLen, output);

    if (aKeyLen != bKeyLen || memcmp(aKey, bKey, aKeyLen) != 0) {
        printf("The keys are different.");
        return 1;
    }

    SPAKE2_CTX_free(alice);
    SPAKE2_CTX_free(bob);
    return 0;
}
