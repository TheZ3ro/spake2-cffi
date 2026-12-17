"""A second, independent implementation of SPAKE2 for the tests.

Pure-Python toy implementation to compare the CFFI library against.

It follows spake25519 from BoringSSL (the protocol used by "adb pair").

THIS IS TEST CODE. It is slow and not constant-time.
Do not use it for real key exchanges.
"""
import hashlib

# The field, the curve constant and the order of the base point of edwards25519.
P = 2 ** 255 - 19
D = (-121665 * pow(121666, P - 2, P)) % P
L = 2 ** 252 + 27742317777372353535851937790883648493
SQRT_M1 = pow(2, (P - 1) // 4, P)

# The seeds that BoringSSL used to make the points M and N.
SEED_M = b'edwards25519 point generation seed (M)'
SEED_N = b'edwards25519 point generation seed (N)'


def _recover_x(y, sign):
    """Return x for the given y, or None if y is not on the curve."""
    if y >= P:
        y -= P
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if x == 0 and sign:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


def decode_point(data):
    """Return the point (x, y) for 32 bytes, or None if they are not a point."""
    value = int.from_bytes(data, 'little')
    y = value & ((1 << 255) - 1)
    x = _recover_x(y, value >> 255)
    if x is None:
        return None
    return (x, y % P)


def encode_point(point):
    x, y = point
    return (y | ((x & 1) << 255)).to_bytes(32, 'little')


def point_add(a, b):
    x1, y1 = a
    x2, y2 = b
    t = D * x1 * x2 * y1 * y2 % P
    x3 = (x1 * y2 + x2 * y1) * pow(1 + t, P - 2, P) % P
    y3 = (y1 * y2 + x1 * x2) * pow(1 - t, P - 2, P) % P
    return (x3, y3)


def point_neg(a):
    return ((P - a[0]) % P, a[1])


def _add_extended(a, b):
    """Add two points in extended coordinates (X, Y, Z, T). No division."""
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    aa = (y1 - x1) * (y2 - x2) % P
    bb = (y1 + x1) * (y2 + x2) % P
    cc = 2 * D * t1 * t2 % P
    dd = 2 * z1 * z2 % P
    e, f, g, h = bb - aa, dd - cc, dd + cc, bb + aa
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def scalar_mult(scalar, point):
    """Return scalar * point. Same result as repeated point_add, but faster."""
    x, y = point
    addend = (x, y, 1, x * y % P)
    result = (0, 1, 1, 0)
    while scalar:
        if scalar & 1:
            result = _add_extended(result, addend)
        addend = _add_extended(addend, addend)
        scalar >>= 1
    z_inv = pow(result[2], P - 2, P)
    return (result[0] * z_inv % P, result[1] * z_inv % P)


def generate_point(seed):
    """Make a point from a seed: hash again and again until the hash is a point."""
    value = hashlib.sha256(seed).digest()
    while True:
        point = decode_point(value)
        if point is not None:
            return point
        value = hashlib.sha256(value).digest()


BASE = decode_point((4 * pow(5, P - 2, P) % P).to_bytes(32, 'little'))
M = generate_point(SEED_M)
N = generate_point(SEED_N)


def _length_prefixed(data):
    return len(data).to_bytes(8, 'little') + data


class ReferenceSpake2:
    """One side of the exchange. |is_alice| selects the role."""

    def __init__(self, is_alice, my_name, their_name):
        self.is_alice = is_alice
        self.my_name = my_name
        self.their_name = their_name

    def generate_msg(self, password, random):
        assert len(random) == 64
        # The private key is the random number reduced modulo L, times 8.
        self.private_key = (int.from_bytes(random, 'little') % L) * 8

        self.password_hash = hashlib.sha512(password).digest()
        scalar = int.from_bytes(self.password_hash, 'little') % L
        # Make the scalar a multiple of 8 by adding multiples of L. This does
        # not change the point for M and N, which are in the prime-order group.
        if scalar & 1:
            scalar += L
        if scalar & 2:
            scalar += 2 * L
        if scalar & 4:
            scalar += 4 * L
        self.password_scalar = scalar

        mask = scalar_mult(scalar, M if self.is_alice else N)
        self.my_msg = encode_point(point_add(scalar_mult(self.private_key, BASE), mask))
        return self.my_msg

    def process_msg(self, their_msg):
        their_point = decode_point(their_msg)
        if their_point is None:
            raise ValueError('not a point on the curve')
        peers_mask = scalar_mult(self.password_scalar, N if self.is_alice else M)
        shared = scalar_mult(self.private_key, point_add(their_point, point_neg(peers_mask)))

        if self.is_alice:
            transcript = (_length_prefixed(self.my_name) + _length_prefixed(self.their_name) +
                          _length_prefixed(self.my_msg) + _length_prefixed(their_msg))
        else:
            transcript = (_length_prefixed(self.their_name) + _length_prefixed(self.my_name) +
                          _length_prefixed(their_msg) + _length_prefixed(self.my_msg))
        transcript += _length_prefixed(encode_point(shared)) + _length_prefixed(self.password_hash)
        return hashlib.sha512(transcript).digest()
