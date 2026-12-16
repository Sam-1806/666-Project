"""
Sanity check for the one-more-unforgeability definition (report Appendix A).

The token value k*HashToGroup(t) is malleable: from N = k*P an adversary gets
a*N = k*(a*P) for free. Unforgeability survives only because HashToGroup is a
random oracle -- the adversary cannot find t' with HashToGroup(t') = a*P.

We make the danger concrete by REPLACING HashToGroup with a steerable map
H(t) = t*G (t read as a scalar). Then one honest issuance on t0 yields
N = k*(t0*G), and for ANY target t' the adversary sets a = t' * t0^{-1} and
computes a*N = k*(t'*G) = k*H(t') -- a valid token for t', with no further
issuance. So one issuance forges arbitrarily many tokens.

A correct OMUF challenger must report this as a win; with the real
(random-oracle) hash it must not. We measure both, to show the definition is
not vacuous and that it is HashToGroup, not the group, that saves the scheme.
"""
from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass

from ..groups import Group
from ..groups import i2osp


def _token(g: Group, t_bytes: bytes, N) -> bytes:
    nb = g.serialize(N)
    return hashlib.sha512(
        i2osp(len(t_bytes), 2) + t_bytes + i2osp(len(nb), 2) + nb
        + b"Finalize"
    ).digest()


@dataclass
class Result:
    hash_kind: str
    issuances: int
    forged: int
    verified: int
    win: bool


def run(group: Group, n_targets: int = 50, steerable: bool = True, seed: int = 0) -> Result:
    g = group
    q = g.order
    # random.Random(seed) is reproducible across processes. Python's builtin
    # hash() is salted per process (PYTHONHASHSEED), so hash(("k", seed)) gave a
    # DIFFERENT key on every run and the experiment could not be reproduced.
    k = random.Random(seed).randrange(1, q)

    def H(t_scalar: int):
        if steerable:
            return g.scalar_base_mul(t_scalar)          # H(t) = t*G  (BROKEN)
        # random-oracle-like: hash the scalar to the group
        return g.hash_to_group(str(t_scalar).encode(), b"omuf-demo")

    # one honest issuance on t0
    t0 = 12345
    N0 = g.scalar_mul(k, H(t0))     # = k * H(t0)
    issuances = 1

    forged = 0
    verified = 0
    for j in range(1, n_targets + 1):
        tprime = t0 + 1 + j
        # adversary's forgery attempt using only N0
        a = (tprime * pow(t0, -1, q)) % q          # works when H(t)=t*G
        N_guess = g.scalar_mul(a, N0)
        token = _token(g, str(tprime).encode(), N_guess)
        forged += 1
        # the "challenger" recomputes the true token k*H(t')
        true_token = _token(g, str(tprime).encode(), g.scalar_mul(k, H(tprime)))
        if token == true_token:
            verified += 1

    win = verified > issuances  # more valid tokens than issuances => one-more forgery
    return Result("steerable t*G" if steerable else "random-oracle",
                  issuances, forged, verified, win)
