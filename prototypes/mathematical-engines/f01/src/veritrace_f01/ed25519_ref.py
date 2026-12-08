"""Independent RFC 8032 Ed25519 verification reference (F01, TEST/DIFFERENTIAL ONLY).

Written from RFC 8032 sections 5.1.2-5.1.7 with integer arithmetic only; shares no
code with OpenSSL / `cryptography`. Slow. It exposes the policy choices that
OD-ED-1 leaves open, so the production primitive (Engine F, OpenSSL) can be
classified case by case instead of by assumption:

  strict_encoding  -- reject non-canonical point encodings (y >= p) and S >= L
                      (RFC 8032 5.1.7 step 1 requires S < L and successful decoding;
                      5.1.3 requires y < p).
  cofactored       -- verify [8][S]B == [8]R + [8][k]A (RFC 8032 permits) instead of
                      the cofactorless [S]B == R + [k]A.
  reject_small_order_A / reject_small_order_R -- optional key / nonce policy.

Nothing here is used to *accept* evidence. Engine F remains the production
primitive; this module classifies its behaviour.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

p = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
d = (-121665 * pow(121666, p - 2, p)) % p
I_SQRT = pow(2, (p - 1) // 4, p)


def _inv(x: int) -> int:
    return pow(x, p - 2, p)


# Extended homogeneous coordinates (X, Y, Z, T), RFC 8032 5.1.4
def _add(P, Q):
    X1, Y1, Z1, T1 = P
    X2, Y2, Z2, T2 = Q
    A = (Y1 - X1) * (Y2 - X2) % p
    B = (Y1 + X1) * (Y2 + X2) % p
    C = T1 * 2 * d * T2 % p
    D = Z1 * 2 * Z2 % p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % p, G * H % p, F * G % p, E * H % p)


def _mul(s: int, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = _add(Q, P)
        P = _add(P, P)
        s >>= 1
    return Q


def _eq(P, Q) -> bool:
    X1, Y1, Z1, _ = P
    X2, Y2, Z2, _ = Q
    return (X1 * Z2 - X2 * Z1) % p == 0 and (Y1 * Z2 - Y2 * Z1) % p == 0


def _recover_x(y: int, sign: int):
    if y >= p:
        return None
    x2 = (y * y - 1) * _inv(d * y * y + 1) % p
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0:
        x = x * I_SQRT % p
    if (x * x - x2) % p != 0:
        return None
    if (x & 1) != sign:
        x = p - x
    return x


def decode_point(b: bytes, *, strict: bool = True):
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= p:
        if strict:
            return None
        y -= p  # lenient reduction, as some implementations do
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % p)


G_Y = 4 * _inv(5) % p
G = (_recover_x(G_Y, 0), G_Y, 1, _recover_x(G_Y, 0) * G_Y % p)
IDENTITY = (0, 1, 1, 0)


def is_small_order(P) -> bool:
    return _eq(_mul(8, P), IDENTITY)


@dataclass(frozen=True)
class Ed25519Policy:
    strict_encoding: bool = True
    cofactored: bool = False
    reject_small_order_A: bool = False
    reject_small_order_R: bool = False
    name: str = "rfc8032-cofactorless-strict"


COFACTORLESS_STRICT = Ed25519Policy()
COFACTORED_STRICT = Ed25519Policy(cofactored=True, name="rfc8032-cofactored-strict")
STRICT_NO_SMALL_ORDER = Ed25519Policy(reject_small_order_A=True, reject_small_order_R=True,
                                      name="cofactorless-strict-no-small-order")


def verify(public_key: bytes, message: bytes, signature: bytes, policy: Ed25519Policy = COFACTORLESS_STRICT) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    A = decode_point(public_key, strict=policy.strict_encoding)
    if A is None:
        return False
    Rb, Sb = signature[:32], signature[32:]
    R = decode_point(Rb, strict=policy.strict_encoding)
    if R is None:
        return False
    S = int.from_bytes(Sb, "little")
    if S >= L:
        return False
    if policy.reject_small_order_A and is_small_order(A):
        return False
    if policy.reject_small_order_R and is_small_order(R):
        return False
    k = int.from_bytes(hashlib.sha512(Rb + public_key + message).digest(), "little") % L
    lhs = _mul(S, G)
    rhs = _add(R, _mul(k, A))
    if policy.cofactored:
        return _eq(_mul(8, lhs), _mul(8, rhs))
    return _eq(lhs, rhs)
