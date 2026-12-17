import os

from ._spake2_cffi import lib, ffi

__all__ = ["Spake2", "Spake2_Alice", "Spake2_Bob", "Spake2Error"]


class Spake2Error(Exception):
    """The SPAKE2 operation failed (wrong state or a bad message from the peer)."""


def _to_bytes(name, value):
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError('%s must be bytes, not %s' % (name, type(value).__name__))
    return bytes(value)


def _wipe(buf, size):
    ffi.memmove(buf, bytes(size), size)


class Spake2:
    Alice = lib.spake2_role_alice
    Bob = lib.spake2_role_bob

    def __init__(self, my_role, my_name, their_name):
        self._ctx = None
        if my_role not in (Spake2.Alice, Spake2.Bob):
            raise ValueError('my_role must be Spake2.Alice or Spake2.Bob')
        # The names include a final NUL byte, the same as "adb pair" does
        # (it hashes sizeof() of a C string). The two sides must agree on this.
        my_name = _to_bytes('my_name', my_name) + b'\0'
        their_name = _to_bytes('their_name', their_name) + b'\0'

        _my_name = ffi.new("uint8_t[]", my_name)
        _their_name = ffi.new("uint8_t[]", their_name)
        ctx = lib.SPAKE2_CTX_new(my_role, _my_name, len(my_name), _their_name, len(their_name))
        if ctx == ffi.NULL:
            raise MemoryError('could not allocate the SPAKE2 context')
        # ffi.gc frees the context one time only, when the last reference goes away.
        self._ctx = ffi.gc(ctx, lib.SPAKE2_CTX_free)

    # A copy would share the C context (and its private key) with the original.
    def __copy__(self):
        raise TypeError('Spake2 objects cannot be copied')

    def __deepcopy__(self, memo):
        raise TypeError('Spake2 objects cannot be copied')

    def __reduce__(self):
        raise TypeError('Spake2 objects cannot be pickled')

    def generate_msg(self, password):
        # A list or tuple of integers (0 to 255) is also accepted as a password.
        if isinstance(password, (list, tuple)):
            password = bytes(password)
        password = _to_bytes('password', password)
        _out_msg = ffi.new("uint8_t[]", lib.SPAKE2_MAX_MSG_SIZE)
        _out_msg_len = ffi.new("size_t *")
        _out_msg_len[0] = 0
        # One byte more than the password, so that an empty password is valid.
        _password = ffi.new("uint8_t[]", len(password) + 1)
        ffi.memmove(_password, password, len(password))

        # The private key is made from these bytes. They must come from the
        # operating system's secure random source.
        _seed = ffi.new("uint8_t[]", os.urandom(lib.SPAKE2_RANDOM_SIZE))

        try:
            ret = lib.SPAKE2_generate_msg(self._ctx, _out_msg, _out_msg_len, lib.SPAKE2_MAX_MSG_SIZE, _password, len(password), _seed, lib.SPAKE2_RANDOM_SIZE)
        finally:
            _wipe(_seed, lib.SPAKE2_RANDOM_SIZE)
            _wipe(_password, len(password) + 1)
        out_msg_len = _out_msg_len[0]
        if ret != 1 or out_msg_len == 0:
            raise Spake2Error('generate_msg error: a message was already generated')
        return bytes(ffi.buffer(_out_msg, out_msg_len))

    def process_msg(self, their_msg):
        their_msg = _to_bytes('their_msg', their_msg)
        if len(their_msg) != lib.SPAKE2_MAX_MSG_SIZE:
            raise Spake2Error('process_msg error: the message must be %d bytes' % lib.SPAKE2_MAX_MSG_SIZE)
        _out_key = ffi.new("uint8_t[]", lib.SPAKE2_MAX_KEY_SIZE)
        _out_key_len = ffi.new("size_t *")
        _out_key_len[0] = 0
        _their_msg = ffi.new("uint8_t[]", their_msg)

        ret = lib.SPAKE2_process_msg(self._ctx, _out_key, _out_key_len, lib.SPAKE2_MAX_KEY_SIZE, _their_msg, len(their_msg))
        out_key_len = _out_key_len[0]
        if ret != 1 or out_key_len == 0:
            raise Spake2Error('process_msg error: wrong state or invalid message')
        try:
            return bytes(ffi.buffer(_out_key, out_key_len))
        finally:
            _wipe(_out_key, lib.SPAKE2_MAX_KEY_SIZE)


class Spake2_Alice(Spake2):
    def __init__(self, my_name, their_name):
        super().__init__(Spake2.Alice, my_name, their_name)


class Spake2_Bob(Spake2):
    def __init__(self, my_name, their_name):
        super().__init__(Spake2.Bob, my_name, their_name)
