import os

from pathlib import Path

from cffi import FFI
ffibuilder = FFI()

cpp_path = Path("cpp") / "spake2-c"

sources = []
sources.append(str(cpp_path / "sha512.c"))
sources.append(str(cpp_path / "spake2.c"))

include_dirs = []
include_dirs.append(str(cpp_path / "include"))
include_dirs.append(str(cpp_path))

# spake2-c takes its private scalar from rand(), which is not a secure random
# source. We do not change the submodule. Instead, every source file is
# compiled with rand renamed to spake2cffi_rand, and that function hands out
# bytes that the Python wrapper got from os.urandom().
ffibuilder.set_source(
    "_spake2_cffi",
    """
    #include <string.h>
    #include "spake2/spake2.h"

    #define SPAKE2CFFI_SEED_SIZE 64

    static __thread uint8_t spake2cffi_seed[SPAKE2CFFI_SEED_SIZE];
    static __thread size_t spake2cffi_seed_pos = SPAKE2CFFI_SEED_SIZE;

    static void spake2cffi_wipe(void *p, size_t len) {
      volatile uint8_t *v = (volatile uint8_t *) p;
      while (len--) {
        *v++ = 0;
      }
    }

    /* Replaces rand() inside spake2-c. Returns one byte of the seed. */
    int spake2cffi_rand(void) {
      if (spake2cffi_seed_pos >= SPAKE2CFFI_SEED_SIZE) {
        /* No secure bytes left: stop, do not make a weak key. */
        abort();
      }
      return spake2cffi_seed[spake2cffi_seed_pos++];
    }

    static int spake2cffi_generate_msg(struct spake2_ctx_st *ctx,
                        uint8_t *out, size_t *out_len, size_t max_out_len,
                        const uint8_t *password, size_t password_len,
                        const uint8_t *seed, size_t seed_len) {
      int ret;
      size_t used;

      if (ctx == NULL || seed_len != SPAKE2CFFI_SEED_SIZE) {
        return 0;
      }
      memcpy(spake2cffi_seed, seed, SPAKE2CFFI_SEED_SIZE);
      spake2cffi_seed_pos = 0;

      ret = SPAKE2_generate_msg(ctx, out, out_len, max_out_len,
                                password, password_len);

      used = spake2cffi_seed_pos;
      spake2cffi_seed_pos = SPAKE2CFFI_SEED_SIZE;
      spake2cffi_wipe(spake2cffi_seed, SPAKE2CFFI_SEED_SIZE);

      /* If a message was made but the seed was not fully read, spake2-c did
         not take its random bytes from us. Do not let that message out. */
      if (ret == 1 && used != SPAKE2CFFI_SEED_SIZE) {
        spake2cffi_wipe(out, max_out_len);
        *out_len = 0;
        return 0;
      }
      return ret;
    }
    """,
    include_dirs=include_dirs,
    sources=sources,
    define_macros=[("rand", "spake2cffi_rand")],
)

ffibuilder.cdef("""
#define SPAKE2_MAX_MSG_SIZE 32
#define SPAKE2_MAX_KEY_SIZE 64

enum spake2_role_t {
  spake2_role_alice,
  spake2_role_bob,
};

enum spake2_state_t {
  spake2_state_init = 0,
  spake2_state_msg_generated,
  spake2_state_key_generated,
};

struct spake2_ctx_st {
  uint8_t private_key[32];
  uint8_t my_msg[32];
  uint8_t password_scalar[32];
  uint8_t password_hash[64];
  uint8_t *my_name;
  size_t my_name_len;
  uint8_t *their_name;
  size_t their_name_len;
  enum spake2_role_t my_role;
  enum spake2_state_t state;
  char disable_password_scalar_hack;
};

extern struct spake2_ctx_st *SPAKE2_CTX_new(enum spake2_role_t my_role,
				    const uint8_t *my_name, size_t my_name_len,
				    const uint8_t *their_name, size_t their_name_len);

extern void SPAKE2_CTX_free(struct spake2_ctx_st *ctx);

extern int SPAKE2_generate_msg(struct spake2_ctx_st *ctx,
				    uint8_t *out, size_t *out_len, size_t max_out_len,
                    const uint8_t *password, size_t password_len);

extern int SPAKE2_process_msg(struct spake2_ctx_st *ctx,
				    uint8_t *out_key, size_t *out_key_len,
                    size_t max_out_key_len, const uint8_t *their_msg,
                    size_t their_msg_len);

#define SPAKE2CFFI_SEED_SIZE 64

static int spake2cffi_generate_msg(struct spake2_ctx_st *ctx,
                    uint8_t *out, size_t *out_len, size_t max_out_len,
                    const uint8_t *password, size_t password_len,
                    const uint8_t *seed, size_t seed_len);
""")

if __name__ == "__main__":
    ffibuilder.compile(verbose=True)