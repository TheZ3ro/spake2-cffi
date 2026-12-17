import sys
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

# Options for GCC and Clang. The MSVC compiler does not know them.
extra_compile_args = []
if sys.platform != "win32":
    extra_compile_args += [
        # Do not export the C functions from the extension module.
        "-fvisibility=hidden",
        "-fstack-protector-strong",
        "-U_FORTIFY_SOURCE",
        "-D_FORTIFY_SOURCE=2",
    ]

# cpp/spake2-c is a fork of github.com/MuntashirAkon/spake2-c (starting from commit 0d15933).
# See cpp/spake2-c/README.md for the changes from upstream.
ffibuilder.set_source(
    "spake2._spake2_cffi",
    """
    #include "spake2/spake2.h"
    """,
    include_dirs=include_dirs,
    sources=sources,
    extra_compile_args=extra_compile_args,
)

ffibuilder.cdef("""
#define SPAKE2_MAX_MSG_SIZE 32
#define SPAKE2_MAX_KEY_SIZE 64
#define SPAKE2_RANDOM_SIZE 64

enum spake2_role_t {
  spake2_role_alice,
  spake2_role_bob,
};

struct spake2_ctx_st;

struct spake2_ctx_st *SPAKE2_CTX_new(enum spake2_role_t my_role,
                    const uint8_t *my_name, size_t my_name_len,
                    const uint8_t *their_name, size_t their_name_len);

void SPAKE2_CTX_free(struct spake2_ctx_st *ctx);

int SPAKE2_generate_msg(struct spake2_ctx_st *ctx,
                    uint8_t *out, size_t *out_len, size_t max_out_len,
                    const uint8_t *password, size_t password_len,
                    const uint8_t *random, size_t random_len);

int SPAKE2_process_msg(struct spake2_ctx_st *ctx,
                    uint8_t *out_key, size_t *out_key_len,
                    size_t max_out_key_len, const uint8_t *their_msg,
                    size_t their_msg_len);
""")

if __name__ == "__main__":
    ffibuilder.compile(verbose=True)
