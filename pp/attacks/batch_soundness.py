"""
Attack: break soundness of the batched DLEQ proof under PER_ELEMENT weights.

Goal. A cheating issuer answers a batch so that BOTH answers are wrong
(D_i != k*C_i, so each carries a tag it can recognize at redemption), yet the
single composite DLEQ proof still verifies. For batch size 2 the issuer sets

    D_i = k*C_i + e_i*G        (e_i != 0  =>  position i is tagged)

The composite check accepts iff  Z = k*M, i.e.

    d_0*(D_0 - k*C_0) + d_1*(D_1 - k*C_1) = 0
    (d_0*e_0 + d_1*e_1) * G = 0
    d_0*e_0 + d_1*e_1 ≡ 0   (mod q)

Under PER_ELEMENT weights, d_i depends only on (i, C_i, D_i) = (i, C_i, e_i),
NOT on the other position. So the two positions are independent and we can
meet in the middle:

    side A: sample e_0, store table[(d_0*e_0) mod q] = e_0
    side B: sample e_1, look up (-(d_1*e_1)) mod q in the table

A collision yields (e_0, e_1) with both != 0. Cost ~ 2*sqrt(q) hashes instead
of the ~q that the q_H/q soundness bound would suggest -- a generalized-birthday
(k-sum) speedup. Feasible in the toy group; infeasible at ristretto255's
~2^252 order, which is the quantitative point.

Under WHOLE_BATCH weights the seed (hence every d_i) depends on the whole
batch, so side A cannot be precomputed and this strategy does not apply.
"""
from __future__ import annotations

import math
import random
from dataclasses import dataclass

from ..groups import Group
from .. import oprf, dleq


@dataclass
class Result:
    group: str
    q_bits: float
    success: bool
    queries: int            # hashes spent (|A| + |B|)
    sqrt_q: int
    e0: int
    e1: int
    both_wrong: bool
    proof_verifies: bool


def mitm_attack(group: Group, c: float = 2.0, seed: int = 0) -> Result:
    g = group
    q = g.order
    ctx = oprf.context_string(g)
    rng = random.Random(seed)

    k, pk = oprf.derive_key_pair(g, b"cheat-issuer", b"pp")
    G = g.generator()

    # client's blinded batch (batch size 2)
    C = [oprf.blind(g, b"t0").blinded_element, oprf.blind(g, b"t1").blinded_element]
    kC = [g.scalar_mul(k, C[0]), g.scalar_mul(k, C[1])]

    s = dleq.per_element_seed(g, ctx, pk)
    side = max(1, int(c * math.isqrt(q)))

    # side A
    table = {}
    for _ in range(side):
        e0 = rng.randrange(1, q)
        D0 = g.add(kC[0], g.scalar_mul(e0, G))
        d0 = dleq.weight(g, ctx, s, 0, C[0], D0)
        table[(d0 * e0) % q] = e0

    # side B
    found = None
    queries_b = 0
    for _ in range(side):
        queries_b += 1
        e1 = rng.randrange(1, q)
        D1 = g.add(kC[1], g.scalar_mul(e1, G))
        d1 = dleq.weight(g, ctx, s, 1, C[1], D1)
        need = (-(d1 * e1)) % q
        if need in table:
            found = (table[need], e1)
            break

    queries = side + queries_b
    if found is None:
        return Result(g.name, round(math.log2(q), 1), False, queries,
                      math.isqrt(q), 0, 0, False, False)

    e0, e1 = found
    D = [g.add(kC[0], g.scalar_mul(e0, G)), g.add(kC[1], g.scalar_mul(e1, G))]
    both_wrong = (not g.equal(D[0], kC[0])) and (not g.equal(D[1], kC[1]))
    # issuer makes an HONEST proof on the composite (which really is a DH tuple)
    proof = dleq.prove(g, ctx, k, pk, C, D, dleq.WeightMode.PER_ELEMENT)
    ok = oprf.client_verify_batch(g, pk, C, D, proof, dleq.WeightMode.PER_ELEMENT)
    return Result(g.name, round(math.log2(q), 1), True, queries, math.isqrt(q),
                  e0, e1, both_wrong, ok)


def whole_batch_guard(group: Group, c: float = 2.0, seed: int = 0) -> bool:
    """Sanity: the same side-A precomputation is meaningless under WHOLE_BATCH,
    because the weight of position 0 cannot be computed without D_1. We confirm
    the modes genuinely differ by checking that a batch forged for PER_ELEMENT
    does NOT verify under WHOLE_BATCH."""
    g = group
    r = mitm_attack(g, c=c, seed=seed)
    if not r.success:
        return False
    ctx = oprf.context_string(g)
    k, pk = oprf.derive_key_pair(g, b"cheat-issuer", b"pp")
    G = g.generator()
    C = [oprf.blind(g, b"t0").blinded_element, oprf.blind(g, b"t1").blinded_element]
    kC = [g.scalar_mul(k, C[0]), g.scalar_mul(k, C[1])]
    D = [g.add(kC[0], g.scalar_mul(r.e0, G)), g.add(kC[1], g.scalar_mul(r.e1, G))]
    proof_wb = dleq.prove(g, ctx, k, pk, C, D, dleq.WeightMode.WHOLE_BATCH)
    # proof is valid for the WHOLE_BATCH composite, but that composite's Z != k*M
    # unless the errors happen to cancel under the new weights -- which they won't.
    return not oprf.client_verify_batch(g, pk, C, D, proof_wb, dleq.WeightMode.WHOLE_BATCH)
