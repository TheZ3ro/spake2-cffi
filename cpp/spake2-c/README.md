# SPAKE2-C

> This is a fork of [MuntashirAkon/spake2-c](https://github.com/MuntashirAkon/spake2-c) library.
>
> It was taken from upstream commit `0d15933` and is kept inside
> [spake2-cffi](https://github.com/TheZ3ro/spake2-cffi).
>
> Changes from upstream:
> - `SPAKE2_generate_msg` takes 64 random bytes from the caller. Upstream used `rand()`, which made the private key predictable.
> - `SPAKE2_CTX_new` checks its arguments and its memory allocations.
> - `SPAKE2_CTX_free` and the two protocol functions erase their secrets.
> - `SPAKE2_process_msg` does not print to stdout.
> - The SHA-512 code from glibc was replaced with a new one (`sha512.c`, `sha512.h`, ISC license).
>   It gives the same result on little-endian and big-endian machines and needs no `endian.h`, so it also builds on Windows.
> - The password scalar arithmetic in `spake2.c` works on bytes, so the library also gives correct results on big-endian machines.
> - Only the four `SPAKE2_*` functions are exported. All the other functions (curve and hash) are internal.

Implementation of SPAKE2 protocol in C, fully compatible with the BoringSSL implementation.

## Get Started

If you have `make` installed, you can easily install the library in Linux or macOS by running
```sh
make install
```
or, to build a shared/dynamic library in Linux/macOS/Windows:
```sh
make build
```
In the latter case, you have to copy or add the contents of the `./include/` directory to your include path as well as add the shared library in the library path.

After installing the library, you can simply import `<spake2/spake2.h>`.

```c
// Create alice (client) and bob (server)
struct spake2_ctx_st *alice = SPAKE2_CTX_new(spake2_role_alice, kClientName, sizeof(kClientName), kServerName, sizeof(kServerName));
struct spake2_ctx_st *bob = SPAKE2_CTX_new(spake2_role_bob, kServerName, sizeof(kServerName), kClientName, sizeof(kClientName));
// TODO: Check if any of them returns NULL, and if so, fail operation

// The fields below are kept for compatibility with BoringSSL (if you use them)
// alice->disable_password_scalar_hack = (char) 1;
// bob->disable_password_scalar_hack = (char) 1;

// Fill aRandom and bRandom (SPAKE2_RANDOM_SIZE bytes each) from a secure random
// source: getrandom(), arc4random_buf(), BCryptGenRandom() or /dev/urandom.
// Never use rand().

// Generate message from password
int statusAlice = SPAKE2_generate_msg(alice, aMessage, &aMsgSize, SPAKE2_MAX_MSG_SIZE, kPassword, sizeof(kPassword), aRandom, sizeof(aRandom));
int statusBob = SPAKE2_generate_msg(bob, bMessage, &bMsgSize, SPAKE2_MAX_MSG_SIZE, kPassword, sizeof(kPassword), bRandom, sizeof(bRandom));
// TODO: Check if the status is 1 (success) or fail operation

// Get key from message
statusAlice = SPAKE2_process_msg(alice, aKey, &aKeyLen, sizeof(aKey), (uint8_t *) bMessage, bMsgSize);
statusBob = SPAKE2_process_msg(bob, bKey, &bKeyLen, sizeof(bKey), (uint8_t *) aMessage, aMsgSize);
// TODO: Check if the status is 1 (success) or fail operation

// At this point, aKey and bKey should be the same.

// Free the contexts. This also erases the secrets in them.
SPAKE2_CTX_free(alice);
SPAKE2_CTX_free(bob);
```

## C++ wrapper
Coming soon.

## Licenses

Portions of this library is available under the terms of Apache-2.0 license, ISC license and MIT license. The library itself is licensed under LGPL-3.0 or later.
