"""
Forge a batch proof under PER_ELEMENT weights, batch size 2.

The issuer answers D_i = k*C_i + e_i*G with both e_i nonzero, so both answers
are wrong. The composite check accepts iff Z = k*M, which here reduces to

    d_0*e_0 + d_1*e_1 == 0  (mod q)

Under PER_ELEMENT the seed is derived from pk alone, so d_i depends on
(i, C_i, D_i) and not on the other position. The positions are therefore
independent and we can meet in the middle: store (d_0*e_0) mod q for many e_0,
then look up -(d_1*e_1) mod q for many e_1. That costs ~2*sqrt(q) hashes
instead of the ~q the q_H/q soundness bound would suggest.

Under WHOLE_BATCH the seed covers every (C_j, D_j), so changing any D_j changes
every d_i and side A cannot be precomputed. whole_batch_native_attack mounts
the grind there and measures that it does not come in at sqrt(q).

The forgery breaks soundness: the client accepts a proof for a false statement,
and accepts two wrong answers. It does not follow that the issuer can recognise
those answers at redemption. The client finalizes
N_i = k*P_i + (r_i^-1 * e_i)*G, and r_i is its secret blind, so the offset is
unpredictable. severity.py works that out.

One mitigating factor: the C_i are client-chosen and fresh each session, so the
grind is not amortizable. The issuer pays the full cost for every batch and
nothing carries over to the next client.
"""
from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from typing import List, Optional

from ..groups import Group
from .. import oprf, dleq


@dataclass
class Batch:
    """The batch an attack ran against.

    Travels with the result so a follow-up can re-use it. Rebuilding the batch
    with a fresh oprf.blind() gives different C_i, and errors ground against
    one batch mean nothing against another.
    """
    C: List = field(repr=False)
    kC: List = field(repr=False)
    k: int = 0
    pk: object = field(default=None, repr=False)


@dataclass
class Result:
    group: str
    q_bits: float
    success: bool           # VERIFIED forgery: both answers wrong AND proof accepts
    collision_found: bool   # the table collision alone -- strictly weaker
    queries: int            # hashes spent (|A| + |B|)
    sqrt_q: int
    e0: int
    e1: int
    both_wrong: bool
    proof_verifies: bool
    batch: Optional[Batch] = None


def mitm_attack(group: Group, c: float = 2.0, seed: int = 0) -> Result:
    """Meet-in-the-middle forgery of a batch-of-2 proof under PER_ELEMENT.

    success means a verified forgery: both answers wrong and the proof accepted
    by the real verifier. A bare table collision is reported separately as
    collision_found, since only the verifier settles whether a client accepts.
    """
    g = group
    q = g.order
    ctx = oprf.context_string(g)
    rng = random.Random(seed)

    k, pk = oprf.derive_key_pair(g, b"cheat-issuer", b"pp")
    G = g.generator()

    # client's blinded batch (batch size 2)
    # Blinds are drawn from the seeded rng, not from `secrets`, so a given seed
    # reproduces the whole experiment -- batch included.
    C = [oprf.blind(g, b"t0", r=rng.randrange(1, q)).blinded_element,
         oprf.blind(g, b"t1", r=rng.randrange(1, q)).blinded_element]
    kC = [g.scalar_mul(k, C[0]), g.scalar_mul(k, C[1])]
    batch = Batch(C=C, kC=kC, k=k, pk=pk)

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
        return Result(g.name, round(math.log2(q), 1), False, False, queries,
                      math.isqrt(q), 0, 0, False, False, batch)

    e0, e1 = found
    D = [g.add(kC[0], g.scalar_mul(e0, G)), g.add(kC[1], g.scalar_mul(e1, G))]
    both_wrong = (not g.equal(D[0], kC[0])) and (not g.equal(D[1], kC[1]))
    # issuer makes an HONEST proof on the composite (which really is a DH tuple)
    proof = dleq.prove(g, ctx, k, pk, C, D, dleq.WeightMode.PER_ELEMENT)
    ok = oprf.client_verify_batch(g, pk, C, D, proof, dleq.WeightMode.PER_ELEMENT)
    return Result(g.name, round(math.log2(q), 1),
                  success=(both_wrong and ok), collision_found=True,
                  queries=queries, sqrt_q=math.isqrt(q), e0=e0, e1=e1,
                  both_wrong=both_wrong, proof_verifies=ok, batch=batch)


@dataclass
class GuardResult:
    """Both modes, judged on the SAME forged batch."""
    per_element_accepts: bool
    whole_batch_accepts: bool
    ok: bool            # the proposition: accepted under PER_ELEMENT, rejected under WHOLE_BATCH


def whole_batch_guard(group: Group, c: float = 2.0, seed: int = 0) -> GuardResult:
    """The repair, tested on the batch the forgery was ground against.

    Checks that one forged (C, D) is accepted under PER_ELEMENT and rejected
    under WHOLE_BATCH. Both verdicts are returned, so the check fails if the
    modes are ever made to agree.
    """
    g = group
    r = mitm_attack(g, c=c, seed=seed)
    if not r.success or r.batch is None:
        return GuardResult(False, False, False)

    ctx = oprf.context_string(g)
    b = r.batch
    G = g.generator()
    # SAME batch the errors were ground against -- do not rebuild it.
    D = [g.add(b.kC[0], g.scalar_mul(r.e0, G)),
         g.add(b.kC[1], g.scalar_mul(r.e1, G))]

    proof_pe = dleq.prove(g, ctx, b.k, b.pk, b.C, D, dleq.WeightMode.PER_ELEMENT)
    accepts_pe = oprf.client_verify_batch(g, b.pk, b.C, D, proof_pe,
                                          dleq.WeightMode.PER_ELEMENT)

    proof_wb = dleq.prove(g, ctx, b.k, b.pk, b.C, D, dleq.WeightMode.WHOLE_BATCH)
    accepts_wb = oprf.client_verify_batch(g, b.pk, b.C, D, proof_wb,
                                          dleq.WeightMode.WHOLE_BATCH)

    return GuardResult(accepts_pe, accepts_wb, accepts_pe and not accepts_wb)


@dataclass
class NativeResult:
    """Grinding the forgery natively under WHOLE_BATCH weights."""
    group: str
    q_bits: float
    mode: str
    success: bool
    trials: int
    weight_evals: int       # comparable unit to mitm_attack's `queries`
    budget_weight_evals: int
    sqrt_q: int
    expected_trials: int     # 1/q per trial => q trials expected


def whole_batch_native_attack(group: Group, budget_mult: float = 4.0,
                              seed: int = 0) -> NativeResult:
    """Mount the grind under WHOLE_BATCH, rather than relying on transfer failure.

    That a PER_ELEMENT-forged batch fails under WHOLE_BATCH only says those
    particular errors do not happen to work. The question is whether the attack
    can be re-mounted natively, and at what cost.

    Under WHOLE_BATCH the seed binds every (C_j, D_j), so perturbing any D_j
    rerandomizes every d_i. Nothing is separable, so the attacker can only
    sample a whole (e_0, e_1) and test it: 1/q per trial, ~q expected.

    The budget is budget_mult * sqrt(q) weight evaluations, the unit and order
    at which the PER_ELEMENT attack wins. Failure at that budget is the
    measurement.
    """
    g = group
    q = g.order
    ctx = oprf.context_string(g)
    rng = random.Random(seed)

    k, pk = oprf.derive_key_pair(g, b"cheat-issuer", b"pp")
    G = g.generator()
    C = [oprf.blind(g, b"t0", r=rng.randrange(1, q)).blinded_element,
         oprf.blind(g, b"t1", r=rng.randrange(1, q)).blinded_element]
    kC = [g.scalar_mul(k, C[0]), g.scalar_mul(k, C[1])]

    n = 2
    budget = max(n, int(budget_mult * math.isqrt(q)))
    trials = budget // n     # each trial recomputes all n weights from scratch

    weight_evals = 0
    success = False
    for _ in range(trials):
        e = [rng.randrange(1, q) for _ in range(n)]
        D = [g.add(kC[i], g.scalar_mul(e[i], G)) for i in range(n)]
        # WHOLE_BATCH composites: the seed binds the whole batch, so this is a
        # fresh evaluation of every weight, every trial.
        M, Z, _ = dleq.compute_composites(g, ctx, pk, C, D,
                                          dleq.WeightMode.WHOLE_BATCH)
        weight_evals += n
        # the composite proof verifies iff Z == k*M
        if g.equal(Z, g.scalar_mul(k, M)):
            proof = dleq.prove(g, ctx, k, pk, C, D, dleq.WeightMode.WHOLE_BATCH)
            if (oprf.client_verify_batch(g, pk, C, D, proof,
                                         dleq.WeightMode.WHOLE_BATCH)
                    and not g.equal(D[0], kC[0]) and not g.equal(D[1], kC[1])):
                success = True
                break

    return NativeResult(g.name, round(math.log2(q), 1), "WHOLE_BATCH",
                        success, trials, weight_evals, budget,
                        math.isqrt(q), q)
