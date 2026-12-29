"""Ed25519 signatures, standard library only.

An HMAC seal can only be checked by someone holding the same key, and the key
that verifies can also forge. A case handed to a court, a client or a regulator
needs the other property: anyone can check it, only the examiner can make it.
That is a public-key signature, and this is Ed25519 (RFC 8032), written out in
Python because the rest of this tool installs nothing.

It is the RFC's own construction: extended twisted-Edwards coordinates, SHA-512,
and the scalar arithmetic in RFC 8032 section 5.1.5. It has not been audited and
it is not constant-time - the scalar multiply branches on the key bits - so it is
for seals and case files, not for anything that signs under an attacker's clock.

The test vectors in tests/test_ed25519.py are section 7.1 of RFC 8032, fetched
from the RFC text rather than typed from memory, and every one of them has to
sign and verify: a wrong implementation that happens to round-trip would still
fail them.
"""

from __future__ import annotations

import hashlib

Q = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493


def _inv(x: int) -> int:
    return pow(x, Q - 2, Q)


_D = -121665 * _inv(121666) % Q
_I = pow(2, (Q - 1) // 4, Q)


def _x_recover(y: int) -> int:
    xx = (y * y - 1) * _inv(_D * y * y + 1) % Q
    x = pow(xx, (Q + 3) // 8, Q)
    if (x * x - xx) % Q != 0:
        x = x * _I % Q
    if x % 2 != 0:
        x = Q - x
    return x


_BY = 4 * _inv(5) % Q
_BX = _x_recover(_BY)
_B = (_BX % Q, _BY % Q, 1, _BX * _BY % Q)
_IDENTITY = (0, 1, 1, 0)


def _add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % Q
    b = (p[1] + p[0]) * (q[1] + q[0]) % Q
    c = 2 * p[3] * q[3] * _D % Q
    d = 2 * p[2] * q[2] % Q
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % Q, g * h % Q, f * g % Q, e * h % Q)


def _mul(scalar: int, point):
    result = _IDENTITY
    while scalar > 0:
        if scalar & 1:
            result = _add(result, point)
        point = _add(point, point)
        scalar >>= 1
    return result


def _equal(p, q) -> bool:
    return ((p[0] * q[2] - q[0] * p[2]) % Q == 0
            and (p[1] * q[2] - q[1] * p[2]) % Q == 0)


def _compress(point) -> bytes:
    z = _inv(point[2])
    x = point[0] * z % Q
    y = point[1] * z % Q
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decompress(data: bytes):
    if len(data) != 32:
        raise ValueError("a point is 32 bytes")
    value = int.from_bytes(data, "little")
    y = value & ((1 << 255) - 1)
    x = _x_recover(y)
    if (x & 1) != (value >> 255):
        x = Q - x
    point = (x, y, 1, x * y % Q)
    # the point has to be in the prime-order subgroup, or a small-order point
    # could be used to make one signature verify against several messages
    if not _equal(_mul(L, point), _IDENTITY):
        raise ValueError("point is not in the prime-order subgroup")
    return point


def _h(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _secret_scalar(seed: bytes) -> int:
    h = _h(seed)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a


def public_key(seed: bytes) -> bytes:
    """The 32-byte public key for a 32-byte seed."""
    if len(seed) != 32:
        raise ValueError("a seed is 32 bytes")
    return _compress(_mul(_secret_scalar(seed), _B))


def sign(message: bytes, seed: bytes, public: bytes = None) -> bytes:
    """A 64-byte signature over the message."""
    if len(seed) != 32:
        raise ValueError("a seed is 32 bytes")
    a = _secret_scalar(seed)
    pk = public if public is not None else _compress(_mul(a, _B))
    r = int.from_bytes(_h(_h(seed)[32:] + message), "little") % L
    rb = _compress(_mul(r, _B))
    k = int.from_bytes(_h(rb + pk + message), "little") % L
    s = (r + k * a) % L
    return rb + s.to_bytes(32, "little")


def verify(signature: bytes, message: bytes, public: bytes) -> bool:
    """True when the signature is this key's over this message."""
    if len(signature) != 64 or len(public) != 32:
        return False
    try:
        r = _decompress(signature[:32])
        a = _decompress(public)
    except ValueError:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        return False
    k = int.from_bytes(_h(signature[:32] + public + message), "little") % L
    return _equal(_mul(s, _B), _add(r, _mul(k, a)))
