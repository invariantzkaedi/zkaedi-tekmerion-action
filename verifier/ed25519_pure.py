#!/usr/bin/env python3
"""M03 Independent Pure-Stdlib RFC 8032 Ed25519 Signature Verifier.

Verification-only (zero private key handling). Zero bare `assert` statements (`python -O -B` safe).
Rejects malleable signatures (S >= L), non-canonical point encodings, and off-curve public keys.
"""
from __future__ import annotations

import base64
import hashlib
import re

_Q = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)
_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def _inv(z: int) -> int:
    return pow(z, _Q - 2, _Q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_D * y * y + 1) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * _inv(5)) % _Q
_BX = _xrecover(_BY)
_B = (_BX % _Q, _BY % _Q, 1, (_BX * _BY) % _Q)
_IDENT = (0, 1, 1, 0)


def _edwards_add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _Q
    b = ((y1 + x1) * (y2 + x2)) % _Q
    c = (2 * t1 * t2 * _D) % _Q
    dd = (2 * z1 * z2) % _Q
    e = (b - a) % _Q
    f = (dd - c) % _Q
    g = (dd + c) % _Q
    h = (b + a) % _Q
    return ((e * f) % _Q, (g * h) % _Q, (f * g) % _Q, (e * h) % _Q)


def _scalarmult(pt: tuple[int, int, int, int], e: int) -> tuple[int, int, int, int]:
    res = _IDENT
    addend = pt
    while e > 0:
        if e & 1:
            res = _edwards_add(res, addend)
        addend = _edwards_add(addend, addend)
        e >>= 1
    return res


def _is_on_curve(pt: tuple[int, int, int, int]) -> bool:
    x, y, z, _ = pt
    if z == 0:
        return False
    inv_z = _inv(z)
    xp = (x * inv_z) % _Q
    yp = (y * inv_z) % _Q
    return (-xp * xp + yp * yp - 1 - _D * xp * xp * yp * yp) % _Q == 0


def _decode_point(enc: bytes) -> tuple[int, int, int, int]:
    if len(enc) != 32:
        raise ValueError("Ed25519 point encoding must be 32 bytes")
    y_bytes = bytearray(enc)
    x_sign = (y_bytes[31] >> 7) & 1
    y_bytes[31] &= 0x7F
    y = int.from_bytes(y_bytes, "little")
    if y >= _Q:
        raise ValueError("Non-canonical y coordinate")
    xx = (y * y - 1) * _inv(_D * y * y + 1) % _Q
    if xx == 0:
        if x_sign:
            raise ValueError("Non-canonical zero point encoding")
        return (0, y, 1, 0)
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if (x * x - xx) % _Q != 0:
        raise ValueError("Point does not lie on Ed25519 curve")
    if (x & 1) != x_sign:
        x = _Q - x
    pt = (x, y, 1, (x * y) % _Q)
    if not _is_on_curve(pt):
        raise ValueError("Point fails curve equation")
    return pt


def _points_equal(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p
    x2, y2, z2, _ = q
    return ((x1 * z2 - x2 * z1) % _Q == 0) and ((y1 * z2 - y2 * z1) % _Q == 0)


def parse_public_key_bytes(key_spec: str) -> bytes:
    if not isinstance(key_spec, str) or not key_spec.strip():
        raise ValueError("Empty Ed25519 public key")
    trimmed = key_spec.strip()
    if "BEGIN PUBLIC KEY" in trimmed:
        b64 = re.sub(r"-----[A-Z ]+-----|\s+", "", trimmed)
        der = base64.b64decode(b64, validate=True)
        if not der.startswith(_SPKI_PREFIX) or len(der) != 44:
            raise ValueError("Unsupported SPKI Ed25519 public key DER")
        return der[len(_SPKI_PREFIX):]
    if not re.fullmatch(r"[0-9a-fA-F]{64}", trimmed):
        raise ValueError("Ed25519 public key must be 64 hex chars or SPKI PEM")
    return bytes.fromhex(trimmed)


def verify_ed25519_raw(public_key_bytes: bytes, message: bytes, signature_bytes: bytes) -> bool:
    if len(public_key_bytes) != 32 or len(signature_bytes) != 64:
        return False
    r_bytes = signature_bytes[:32]
    s_int = int.from_bytes(signature_bytes[32:], "little")
    if s_int >= _L:
        return False
    try:
        a_pt = _decode_point(public_key_bytes)
        r_pt = _decode_point(r_bytes)
    except ValueError:
        return False
    h_digest = hashlib.sha512(r_bytes + public_key_bytes + message).digest()
    h_int = int.from_bytes(h_digest, "little") % _L
    lhs = _scalarmult(_B, s_int)
    rhs = _edwards_add(r_pt, _scalarmult(a_pt, h_int))
    return _points_equal(lhs, rhs)
