"""
Does the batch-soundness gap give the issuer a tagging channel? No.

The issuer's error can take two shapes, and each fails for its own reason.

Additive, D_i = k*C_i + e_i*G. This is the shape the attack can grind, since
d_i*e_i is linear in e_i. The client finalizes

    N_i = r_i^-1 * D_i = k*P_i + (r_i^-1 * e_i)*G

so the offset depends on r_i, the client's secret blind. As r_i ranges over
Zq* the offset ranges over the whole group and the issuer cannot predict the
token. The token also fails verify_finalize, so the forgery destroys the
client's tokens rather than marking them.

Multiplicative, D_i = (k + delta_i)*C_i. Here the blind cancels, giving
N_i = (k + delta_i)*P_i, so the issuer can recompute the token and recognise
it. But the composite check needs

    Z - k*M = sum_i d_i*delta_i*C_i

to be the identity, and that is a condition in the group on client-chosen
points whose discrete logs the issuer does not know, not a condition mod q it
can grind. Two cases:

  delta_i all equal. The condition collapses to M = sum_i d_i*C_i = identity.
  But one delta feeds every d_i, so the positions are not separable, there is
  no meet-in-the-middle, and the cost is ~q.

  delta_i distinct. The positions separate again, but two independent group
  conditions must now hold at once against ~q candidate pairs, giving ~1/q
  expected solutions.

So the shape the issuer can grind is the one it cannot recognise, and the shape
it can recognise is the one it cannot grind. additive_not_recognizable and
multiplicative_not_cancellable check this against the protocol code.
"""
from __future__ import annotations

import hashlib
import math
import random
from dataclasses import dataclass

from ..groups import Group, i2osp
from .. import oprf, dleq


@dataclass
class AdditiveResult:
    """Additive: the grindable error is not recognizable."""
    group: str
    e: int
    token_matches_honest_guess: bool      # issuer guesses the honest token
    token_matches_offset_guess: bool      # issuer guesses k*P + e*G (i.e. assumes r=1)
    token_matches_any_random_r_guess: bool
    random_r_guesses: int
    token_valid_at_redemption: bool       # does the client's token redeem at all?
    recognizable: bool                    # any guess matched


@dataclass
class MultiplicativeResult:
    """Multiplicative: the recognizable error cannot pass the composite check."""
    group: str
    delta_mode: str                       # "uniform" or "distinct"
    recognizable_at_redemption: bool      # issuer predicts the token exactly
    proof_verifies: bool                  # but does the batch get accepted?
    grind_attempts: int
    grind_budget: int
    grind_succeeded: bool


def additive_not_recognizable(group: Group, seed: int = 0,
                              random_r_guesses: int = 256) -> AdditiveResult:
    """Forge one additive error and show the issuer cannot pick the token out."""
    g = group
    q = g.order
    rng = random.Random(seed)
    k, pk = oprf.derive_key_pair(g, b"cheat-issuer", b"pp")
    G = g.generator()

    t = b"severity-additive"
    r = rng.randrange(1, q)
    br = oprf.blind(g, t, r=r)
    C = br.blinded_element
    P = g.hash_to_group(t, oprf._h2g_dst(g))

    e = rng.randrange(1, q)
    D = g.add(g.scalar_mul(k, C), g.scalar_mul(e, G))

    # the client, having accepted the proof, finalizes
    token = oprf.finalize(g, t, r, D)

    # What the issuer knows: k, P, e, t -- but not r.
    # Guess 1: the honest token Hash(t, k*P). verify_finalize recomputes exactly
    # that, so it doubles as "does this token redeem at all?".
    matches_honest = oprf.verify_finalize(g, k, t, token)

    # guess 2: assume r = 1, i.e. N = k*P + e*G
    N_offset = g.add(g.scalar_mul(k, P), g.scalar_mul(e, G))
    matches_offset = (_hash_token(g, t, N_offset) == token)

    # guess 3: brute-force a sample of candidate blinds
    matches_any_r = False
    for _ in range(random_r_guesses):
        r_guess = rng.randrange(1, q)
        N_guess = g.add(g.scalar_mul(k, P),
                        g.scalar_mul(g.scalar_inv(r_guess) * e % q, G))
        if _hash_token(g, t, N_guess) == token:
            matches_any_r = True
            break

    return AdditiveResult(
        group=g.name, e=e,
        token_matches_honest_guess=matches_honest,
        token_matches_offset_guess=matches_offset,
        token_matches_any_random_r_guess=matches_any_r,
        random_r_guesses=random_r_guesses,
        token_valid_at_redemption=matches_honest,
        recognizable=(matches_honest or matches_offset or matches_any_r),
    )


def _hash_token(g: Group, t: bytes, N) -> bytes:
    """Hash(t, N) exactly as Finalize does, given N directly."""
    nb = g.serialize(N)
    return hashlib.sha512(
        i2osp(len(t), 2) + t + i2osp(len(nb), 2) + nb + b"Finalize"
    ).digest()


def multiplicative_not_cancellable(group: Group, delta_mode: str = "uniform",
                                   budget_mult: float = 4.0,
                                   seed: int = 0) -> MultiplicativeResult:
    """Confirm the error is recognizable, then fail to make the batch verify.

    Spends budget_mult * sqrt(q) attempts trying to drive the composite
    residual to the identity -- the order at which the additive attack wins.
    Failure at that budget is the measurement.
    """
    g = group
    q = g.order
    ctx = oprf.context_string(g)
    rng = random.Random(seed)
    k, pk = oprf.derive_key_pair(g, b"cheat-issuer", b"pp")

    n = 2
    ts = [f"severity-mult-{i}".encode() for i in range(n)]
    rs = [rng.randrange(1, q) for _ in range(n)]
    C = [oprf.blind(g, t, r=r).blinded_element for t, r in zip(ts, rs)]
    Ps = [g.hash_to_group(t, oprf._h2g_dst(g)) for t in ts]

    # --- first: confirm the error really is recognizable at redemption ---
    delta0 = rng.randrange(1, q)
    D_demo = [g.scalar_mul((k + delta0) % q, C_i) for C_i in C]
    token0 = oprf.finalize(g, ts[0], rs[0], D_demo[0])
    issuer_guess = _hash_token(g, ts[0], g.scalar_mul((k + delta0) % q, Ps[0]))
    recognizable = (issuer_guess == token0)

    # --- then: try to get such a batch accepted ---
    budget = max(1, int(budget_mult * math.isqrt(q)))
    succeeded = False
    attempts = 0
    for _ in range(budget):
        attempts += 1
        if delta_mode == "uniform":
            d = rng.randrange(1, q)
            deltas = [d] * n
        else:
            deltas = [rng.randrange(1, q) for _ in range(n)]
        D = [g.scalar_mul((k + deltas[i]) % q, C[i]) for i in range(n)]
        M, Z, _ = dleq.compute_composites(g, ctx, pk, C, D,
                                          dleq.WeightMode.PER_ELEMENT)
        if g.equal(Z, g.scalar_mul(k, M)):
            proof = dleq.prove(g, ctx, k, pk, C, D, dleq.WeightMode.PER_ELEMENT)
            if oprf.client_verify_batch(g, pk, C, D, proof,
                                        dleq.WeightMode.PER_ELEMENT):
                succeeded = True
                break

    # report whether a single representative attempt verifies (it should not)
    D_last = [g.scalar_mul((k + delta0) % q, C_i) for C_i in C]
    proof_last = dleq.prove(g, ctx, k, pk, C, D_last, dleq.WeightMode.PER_ELEMENT)
    verifies = oprf.client_verify_batch(g, pk, C, D_last, proof_last,
                                        dleq.WeightMode.PER_ELEMENT)

    return MultiplicativeResult(
        group=g.name, delta_mode=delta_mode,
        recognizable_at_redemption=recognizable,
        proof_verifies=verifies,
        grind_attempts=attempts, grind_budget=budget,
        grind_succeeded=succeeded,
    )
