"""
VOPRF (verifiable OPRF) issuance, following RFC 9497, mode 0x01.

This is Privacy Pass issuance: the client blinds a token input, the issuer
evaluates F_k under its key k and proves it did so with the key behind its
public key, and the client unblinds to a token. The token on input t is

    token = Hash(t, k * HashToGroup(t))

Everything is generic over a Group (real ristretto255 or the toy group).
Batched issuance (one DLEQ over n elements) is supported directly, which is
what the batch-soundness study needs.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import List, Tuple

from .groups import Group, i2osp
from . import dleq


MODE_VOPRF = 0x01


def context_string(group: Group) -> bytes:
    return b"OPRFV1-" + bytes([MODE_VOPRF]) + b"-" + group.name.encode()


def _h2g_dst(group): return b"HashToGroup-" + context_string(group)
def _h2s_dst(group): return b"HashToScalar-" + context_string(group)


def derive_key_pair(group: Group, seed: bytes, key_info: bytes) -> Tuple[int, object]:
    """RFC 9497 Section 3.2. Returns (skS, pkS)."""
    derive_input = seed + i2osp(len(key_info), 2) + key_info
    dst = b"DeriveKeyPair" + context_string(group)
    for counter in range(256):
        sk = group.hash_to_scalar(derive_input + bytes([counter]), dst)
        if sk != 0:
            return sk, group.scalar_base_mul(sk)
    raise RuntimeError("DeriveKeyPair: counter exhausted")


# ---- client side ----

@dataclass
class BlindResult:
    blind: int          # r
    blinded_element: object   # C = r * HashToGroup(t)


def blind(group: Group, token_input: bytes, r: int | None = None) -> BlindResult:
    P = group.hash_to_group(token_input, _h2g_dst(group))
    if r is None:
        r = group.random_scalar()
    return BlindResult(blind=r, blinded_element=group.scalar_mul(r, P))


def finalize(group: Group, token_input: bytes, r: int, evaluated_element) -> bytes:
    """Unblind and hash to the final token. N = r^{-1} * D."""
    N = group.scalar_mul(group.scalar_inv(r), evaluated_element)
    nb = group.serialize(N)
    return hashlib.sha512(
        i2osp(len(token_input), 2) + token_input
        + i2osp(len(nb), 2) + nb
        + i2osp(len(b"Finalize"), 2) + b"Finalize"
    ).digest()


# ---- server side ----

def blind_evaluate(group: Group, k: int, pk, blinded_elements: List,
                   mode: dleq.WeightMode = dleq.WeightMode.PER_ELEMENT):
    """Honest batched evaluation: D_i = k*C_i, plus one DLEQ over the batch."""
    evaluated = [group.scalar_mul(k, C) for C in blinded_elements]
    proof = dleq.prove(group, context_string(group), k, pk, blinded_elements, evaluated, mode)
    return evaluated, proof


def verify_finalize(group: Group, k: int, token_input: bytes, token: bytes) -> bool:
    """Server-side redemption check: recompute k*HashToGroup(t) and the token."""
    P = group.hash_to_group(token_input, _h2g_dst(group))
    N = group.scalar_mul(k, P)
    nb = group.serialize(N)
    expected = hashlib.sha512(
        i2osp(len(token_input), 2) + token_input
        + i2osp(len(nb), 2) + nb
        + i2osp(len(b"Finalize"), 2) + b"Finalize"
    ).digest()
    return expected == token


def client_verify_batch(group: Group, pk, blinded_elements: List, evaluated: List,
                        proof, mode: dleq.WeightMode = dleq.WeightMode.PER_ELEMENT) -> bool:
    """What Finalize does before unblinding: check the issuer's DLEQ proof."""
    return dleq.verify(group, context_string(group), pk, blinded_elements, evaluated, proof, mode)
