"""
DLEQ proofs: a single Chaum-Pedersen proof that an issuer used one key k for a
whole batch, i.e. log_G(pk) = log_{C_i}(D_i) = k for every i.

Batch verification uses the RFC 9497 "composite" trick: collapse the n pairs
(C_i, D_i) into one pair (M, Z) with random weights d_i, then run ONE DLEQ on
(G, pk, M, Z).

    M = sum_i d_i * C_i        Z = sum_i d_i * D_i
    accept iff Z == k * M  (proved in zero knowledge)

The whole project turns on HOW the weights d_i are derived:

  WeightMode.PER_ELEMENT  (what RFC 9497 ComputeComposites actually does)
      The per-batch `seed` is hashed from pk ONLY. Each d_i then hashes
      seed, the index i, and only its own pair (C_i, D_i). So d_i depends on
      D_i but not on D_j for j != i. This is the gap our project studies.

  WeightMode.WHOLE_BATCH  (the repaired version we prove sound)
      The `seed` is hashed from pk AND every (C_j, D_j). Now every d_i depends
      on the entire batch, so a cheating issuer cannot tune one answer without
      disturbing all the weights. This defeats the meet-in-the-middle attack.

Both modes are real, verifying DLEQ proofs; they differ only in seed input.
"""

from __future__ import annotations

import enum
import hashlib
from dataclasses import dataclass
from typing import List, Tuple

from .groups import Group, i2osp


class WeightMode(enum.Enum):
    PER_ELEMENT = "per_element"   # RFC 9497 as written
    WHOLE_BATCH = "whole_batch"   # our repaired variant


@dataclass
class Proof:
    c: int
    s: int


def _seed(group: Group, context: bytes, pk, blinded: List, evaluated: List,
          mode: WeightMode) -> bytes:
    seed_dst = b"Seed-" + context
    h = hashlib.sha512()
    pk_b = group.serialize(pk)
    h.update(i2osp(len(pk_b), 2) + pk_b)
    if mode is WeightMode.WHOLE_BATCH:
        # bind the seed to the entire batch
        for C, D in zip(blinded, evaluated):
            cb, db = group.serialize(C), group.serialize(D)
            h.update(i2osp(len(cb), 2) + cb)
            h.update(i2osp(len(db), 2) + db)
    h.update(i2osp(len(seed_dst), 2) + seed_dst)
    return h.digest()


def compute_composites(group: Group, context: bytes, pk, blinded: List,
                       evaluated: List, mode: WeightMode) -> Tuple[object, object, List[int]]:
    """Return (M, Z, weights). Z uses the evaluated elements (verifier's view)."""
    seed = _seed(group, context, pk, blinded, evaluated, mode)
    h2s_dst = b"HashToScalar-" + context
    weights: List[int] = []
    M = group.identity()
    Z = group.identity()
    for i, (C, D) in enumerate(zip(blinded, evaluated)):
        cb, db = group.serialize(C), group.serialize(D)
        composite_input = (
            i2osp(len(seed), 2) + seed
            + i2osp(i, 2)
            + i2osp(len(cb), 2) + cb
            + i2osp(len(db), 2) + db
            + b"Composite"
        )
        di = group.hash_to_scalar(composite_input, h2s_dst)
        weights.append(di)
        M = group.add(M, group.scalar_mul(di, C))
        Z = group.add(Z, group.scalar_mul(di, D))
    return M, Z, weights


def per_element_seed(group: Group, context: bytes, pk) -> bytes:
    """The PER_ELEMENT seed depends on pk only -- it is independent of the
    batch. This separability is exactly what the meet-in-the-middle attack
    exploits, so the attack code computes it once up front."""
    return _seed(group, context, pk, [], [], WeightMode.PER_ELEMENT)


def weight(group: Group, context: bytes, seed: bytes, i: int, C, D) -> int:
    """One composite weight d_i as a function of (i, C_i, D_i) given the seed."""
    cb, db = group.serialize(C), group.serialize(D)
    composite_input = (
        i2osp(len(seed), 2) + seed
        + i2osp(i, 2)
        + i2osp(len(cb), 2) + cb
        + i2osp(len(db), 2) + db
        + b"Composite"
    )
    return group.hash_to_scalar(composite_input, b"HashToScalar-" + context)


def _challenge(group: Group, context: bytes, pk, M, Z, t2, t3) -> int:
    h2s_dst = b"HashToScalar-" + context
    parts = [group.serialize(x) for x in (pk, M, Z, t2, t3)]
    transcript = b"".join(i2osp(len(p), 2) + p for p in parts) + b"Challenge"
    return group.hash_to_scalar(transcript, h2s_dst)


def prove(group: Group, context: bytes, k: int, pk, blinded: List, evaluated: List,
          mode: WeightMode = WeightMode.PER_ELEMENT, r: int | None = None) -> Proof:
    M, Z, _ = compute_composites(group, context, pk, blinded, evaluated, mode)
    if r is None:
        r = group.random_scalar()
    t2 = group.scalar_base_mul(r)
    t3 = group.scalar_mul(r, M)
    c = _challenge(group, context, pk, M, Z, t2, t3)
    s = (r - c * k) % group.order
    return Proof(c=c, s=s)


def verify(group: Group, context: bytes, pk, blinded: List, evaluated: List,
           proof: Proof, mode: WeightMode = WeightMode.PER_ELEMENT) -> bool:
    try:
        M, Z, _ = compute_composites(group, context, pk, blinded, evaluated, mode)
        # t2 = s*G + c*pk ; t3 = s*M + c*Z   (reconstruct the commitments)
        t2 = group.add(group.scalar_base_mul(proof.s), group.scalar_mul(proof.c, pk))
        t3 = group.add(group.scalar_mul(proof.s, M), group.scalar_mul(proof.c, Z))
        c_prime = _challenge(group, context, pk, M, Z, t2, t3)
    except ValueError:
        # On ristretto255 libsodium rejects a scalar multiplication whose result
        # is the identity, so a degenerate proof (s == 0, or M == identity, or a
        # batch whose composite collapses) raises instead of merely being wrong.
        # A proof we cannot evaluate is a proof we do not accept.
        return False
    return c_prime == proof.c
