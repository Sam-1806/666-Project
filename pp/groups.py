"""
Prime-order group abstraction with two backends.

- RistrettoGroup: the real group used by Privacy Pass (ristretto255), via
  libsodium through ctypes. Validated against RFC 9497 test vectors.
- ToyGroup: a small prime-order Schnorr group (subgroup of Z_p^*). Same
  interface, but order ~2^20..2^26 so that the generic-birthday / meet-in-the-
  middle batch-soundness attack is actually feasible to run.

Design note: scalars are plain Python ints taken mod `order` everywhere in the
generic protocol code. Group *elements* are opaque to callers (raw 32-byte
strings for ristretto, ints for the toy group); always go through the group
methods (add, scalar_mul, equal, serialize, ...) rather than touching them.

This single interface is deliberate: oprf.py, dleq.py and every attack run
UNCHANGED on both the real group and the toy group. Only the group object
differs. That is what lets us say "same code, real vs toy" in the report.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import secrets
from abc import ABC, abstractmethod
from typing import List


def i2osp(n: int, length: int) -> bytes:
    return int(n).to_bytes(length, "big")


def expand_message_xmd_sha512(msg: bytes, dst: bytes, length: int) -> bytes:
    """expand_message_xmd (RFC 9380 Section 5.3.1) with SHA-512."""
    H = hashlib.sha512
    b_in_bytes = 64          # SHA-512 output
    r_in_bytes = 128         # SHA-512 block
    if len(dst) > 255:
        dst = H(b"H2C-OVERSIZE-DST-" + dst).digest()
    ell = (length + b_in_bytes - 1) // b_in_bytes
    if ell > 255 or length > 65535:
        raise ValueError("expand_message_xmd: length too large")
    dst_prime = dst + bytes([len(dst)])
    z_pad = b"\x00" * r_in_bytes
    l_i_b = i2osp(length, 2)
    b0 = H(z_pad + msg + l_i_b + b"\x00" + dst_prime).digest()
    b1 = H(b0 + b"\x01" + dst_prime).digest()
    out = b1
    bi = b1
    for i in range(2, ell + 1):
        xored = bytes(x ^ y for x, y in zip(b0, bi))
        bi = H(xored + bytes([i]) + dst_prime).digest()
        out += bi
    return out[:length]


class Group(ABC):
    name: str
    order: int

    @abstractmethod
    def generator(self): ...
    @abstractmethod
    def identity(self): ...
    @abstractmethod
    def add(self, a, b): ...
    @abstractmethod
    def sub(self, a, b): ...
    @abstractmethod
    def neg(self, a): ...
    @abstractmethod
    def scalar_mul(self, s: int, a): ...
    @abstractmethod
    def scalar_base_mul(self, s: int): ...
    @abstractmethod
    def equal(self, a, b) -> bool: ...
    @abstractmethod
    def serialize(self, a) -> bytes: ...
    @abstractmethod
    def hash_to_group(self, msg: bytes, dst: bytes): ...
    @abstractmethod
    def hash_to_scalar(self, msg: bytes, dst: bytes) -> int: ...

    def random_scalar(self) -> int:
        return secrets.randbelow(self.order - 1) + 1

    def scalar_inv(self, s: int) -> int:
        return pow(s % self.order, -1, self.order)

    def multiscalar(self, scalars: List[int], elems: list):
        """Sum_i scalars[i] * elems[i]."""
        acc = self.identity()
        for s, e in zip(scalars, elems):
            acc = self.add(acc, self.scalar_mul(s, e))
        return acc


# --------------------------------------------------------------------------
# Ristretto255 via libsodium (ctypes)
# --------------------------------------------------------------------------

_RISTRETTO_L = 2**252 + 27742317777372353535851937790883648493


def _load_sodium():
    path = ctypes.util.find_library("sodium") or ctypes.util.find_library("libsodium")
    if path is None:
        # common install locations (macOS Homebrew, Linux)
        for cand in (
            "/opt/homebrew/lib/libsodium.dylib",
            "/usr/local/lib/libsodium.dylib",
            "/usr/lib/x86_64-linux-gnu/libsodium.so.23",
            "libsodium.so.23",
        ):
            try:
                return ctypes.CDLL(cand)
            except OSError:
                continue
        raise OSError(
            "libsodium not found. Install it:\n"
            "  macOS:  brew install libsodium\n"
            "  Debian: apt-get install libsodium23\n"
        )
    return ctypes.CDLL(path)


class RistrettoGroup(Group):
    name = "ristretto255-SHA512"
    order = _RISTRETTO_L

    def __init__(self):
        self._lib = _load_sodium()
        if self._lib.sodium_init() < 0:
            raise RuntimeError("sodium_init failed")
        # element: 32 bytes; identity encodes as 32 zero bytes.
        self._ident = b"\x00" * 32

    def generator(self):
        return self.scalar_base_mul(1)

    def identity(self):
        return self._ident

    def add(self, a, b):
        out = ctypes.create_string_buffer(32)
        if self._lib.crypto_core_ristretto255_add(out, a, b) != 0:
            raise ValueError("ristretto add: invalid point")
        return out.raw[:32]

    def sub(self, a, b):
        out = ctypes.create_string_buffer(32)
        if self._lib.crypto_core_ristretto255_sub(out, a, b) != 0:
            raise ValueError("ristretto sub: invalid point")
        return out.raw[:32]

    def neg(self, a):
        return self.sub(self._ident, a)

    def scalar_mul(self, s: int, a):
        s = s % self.order
        if s == 0:
            # libsodium rejects the zero scalar; 0*P is the identity.
            return self._ident
        out = ctypes.create_string_buffer(32)
        if self._lib.crypto_scalarmult_ristretto255(out, (s).to_bytes(32, "little"), a) != 0:
            raise ValueError("ristretto scalarmult: result is identity or bad point")
        return out.raw[:32]

    def scalar_base_mul(self, s: int):
        s = s % self.order
        if s == 0:
            return self._ident
        out = ctypes.create_string_buffer(32)
        if self._lib.crypto_scalarmult_ristretto255_base(out, (s).to_bytes(32, "little")) != 0:
            raise ValueError("ristretto base mult failed")
        return out.raw[:32]

    def equal(self, a, b) -> bool:
        return bytes(a) == bytes(b)

    def serialize(self, a) -> bytes:
        return bytes(a)

    def hash_to_group(self, msg: bytes, dst: bytes):
        uniform = expand_message_xmd_sha512(msg, dst, 64)
        out = ctypes.create_string_buffer(32)
        if self._lib.crypto_core_ristretto255_from_hash(out, uniform) != 0:
            raise ValueError("from_hash failed")
        return out.raw[:32]

    def hash_to_scalar(self, msg: bytes, dst: bytes) -> int:
        uniform = expand_message_xmd_sha512(msg, dst, 64)
        return int.from_bytes(uniform, "little") % self.order


# --------------------------------------------------------------------------
# Toy Schnorr group: subgroup of Z_p^* of prime order q, p = 2q+1
# --------------------------------------------------------------------------

# Safe-prime parameters (p = 2q + 1, generator g = 4 has order q).
TOY_PARAMS = {
    20: (1048889, 2097779, 4),
    22: (4194581, 8389163, 4),
    24: (16777259, 33554519, 4),
    26: (67108913, 134217827, 4),
}


class ToyGroup(Group):
    """Small prime-order group. `bits` selects q ~ 2**bits."""

    def __init__(self, bits: int = 24):
        if bits not in TOY_PARAMS:
            raise ValueError(f"no toy params for {bits} bits; have {sorted(TOY_PARAMS)}")
        self.q, self.p, self.g = TOY_PARAMS[bits]
        self.order = self.q
        self.name = f"toy-schnorr-2^{bits}"
        self._plen = (self.p.bit_length() + 7) // 8
        self._cofactor = (self.p - 1) // self.q  # = 2

    def generator(self):
        return self.g

    def identity(self):
        return 1

    def add(self, a, b):
        return (a * b) % self.p

    def sub(self, a, b):
        return (a * pow(b, -1, self.p)) % self.p

    def neg(self, a):
        return pow(a, -1, self.p)

    def scalar_mul(self, s: int, a):
        return pow(a, s % self.q, self.p)

    def scalar_base_mul(self, s: int):
        return pow(self.g, s % self.q, self.p)

    def equal(self, a, b) -> bool:
        return a == b

    def serialize(self, a) -> bytes:
        return int(a).to_bytes(self._plen, "big")

    def hash_to_group(self, msg: bytes, dst: bytes):
        for ctr in range(256):
            h = int.from_bytes(hashlib.sha512(dst + bytes([ctr]) + msg).digest(), "big") % self.p
            if h <= 1:
                continue
            e = pow(h, self._cofactor, self.p)  # square -> lands in order-q subgroup
            if e != 1:
                return e
        raise RuntimeError("hash_to_group: exhausted counter")

    def hash_to_scalar(self, msg: bytes, dst: bytes) -> int:
        for ctr in range(256):
            v = int.from_bytes(hashlib.sha512(dst + b"s" + bytes([ctr]) + msg).digest(), "big") % self.q
            if v != 0:
                return v
        raise RuntimeError("hash_to_scalar: exhausted counter")
