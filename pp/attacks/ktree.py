"""
Batch-soundness attack for batch size n > 2, via Wagner's k-tree algorithm.

Same setup as batch_soundness.py but general n: the cheating issuer sets
D_i = k*C_i + e_i*G (e_i != 0 for every i, so every position is tagged) and
needs the composite check to pass:

    sum_i d_i * e_i  ≡ 0   (mod q),     d_i = PER_ELEMENT weight of (i, C_i, D_i)

Writing f_i(e_i) = d_i(e_i) * e_i mod q, this is the n-way k-sum problem:
pick one value from each of n lists so they sum to 0 mod q. Wagner solves it
with lists of size ~ q^{1/(1+log2 n)}, so total work ~ n * q^{1/(1+log2 n)} --
which DROPS as n grows. That is the quantitative statement of "soundness
degrades with batch size."

n must be a power of two. Every reported success is verified against the real
protocol (client_verify_batch), so a success is never a tuning artifact.
"""
from __future__ import annotations

import bisect
import math
import random
from dataclasses import dataclass
from typing import List, Tuple

from ..groups import Group
from .. import oprf, dleq

Entry = Tuple[int, Tuple[Tuple[int, int], ...]]   # (value mod q, ((pos,e),...))


def _signed(v: int, q: int) -> int:
    return v - q if v > q // 2 else v


def _merge_window(A: List[Entry], B: List[Entry], R: int, q: int, cap: int) -> List[Entry]:
    """Keep pairs whose summed value lies within +/-R of 0 (mod q)."""
    B = sorted(B, key=lambda t: t[0])
    bvals = [t[0] for t in B]
    out: List[Entry] = []
    for av, aa in A:
        lo = (-av - R) % q
        hi = (-av + R) % q
        if lo <= hi:
            idxs = range(bisect.bisect_left(bvals, lo), bisect.bisect_right(bvals, hi))
            ranges = [idxs]
        else:  # wrap around 0
            ranges = [range(bisect.bisect_left(bvals, lo), len(B)),
                      range(0, bisect.bisect_right(bvals, hi))]
        for rng in ranges:
            for j in rng:
                bv, ba = B[j]
                out.append(((av + bv) % q, aa + ba))
                if len(out) >= cap:
                    return out
    return out


def _merge_exact(A: List[Entry], B: List[Entry], q: int):
    """Find one pair summing to exactly 0 mod q."""
    index = {}
    for bv, ba in B:
        index.setdefault(bv, ba)
    for av, aa in A:
        hit = index.get((-av) % q)
        if hit is not None:
            return aa + hit
    return None


@dataclass
class Result:
    group: str
    q_bits: float
    n: int
    success: bool
    queries: int            # number of f_i evaluations (leaf entries generated)
    list_size: int
    all_wrong: bool
    proof_verifies: bool


def attack(group: Group, n: int, C: float = 4.0, seed: int = 0) -> Result:
    if n & (n - 1) != 0:
        raise ValueError("n must be a power of two")
    g = group
    q = g.order
    ctx = oprf.context_string(g)
    rng = random.Random(seed)
    a = int(math.log2(n))

    k, pk = oprf.derive_key_pair(g, b"cheat-issuer", b"pp")
    G = g.generator()
    s_bytes = dleq.per_element_seed(g, ctx, pk)

    # client's blinded batch of size n
    Cs = [oprf.blind(g, f"t{i}".encode()).blinded_element for i in range(n)]
    kC = [g.scalar_mul(k, C_i) for C_i in Cs]

    # list size target and shrinking window schedule
    s = max(16, int(C * q ** (1.0 / (a + 1))))
    cap = 8 * s
    if a == 1:
        windows = []                          # n=2: straight to exact MITM
    else:
        # geometric from q/2 down to ~s over the a-1 intermediate levels
        windows = [max(1, int((q / 2) * (2 * s / q) ** (j / (a - 1)))) for j in range(1, a)]

    # build leaf lists: leaf i holds (f_i(e_i), ((i,e_i),))
    def leaf(i: int) -> List[Entry]:
        lst = []
        for _ in range(s):
            e = rng.randrange(1, q)
            D = g.add(kC[i], g.scalar_mul(e, G))
            d = dleq.weight(g, ctx, s_bytes, i, Cs[i], D)
            lst.append(((d * e) % q, ((i, e),)))
        return lst

    lists = [leaf(i) for i in range(n)]
    queries = n * s

    # k-tree: merge adjacent pairs level by level
    level = 0
    while len(lists) > 2:
        R = windows[level] if level < len(windows) else max(1, s)
        merged = []
        for i in range(0, len(lists), 2):
            merged.append(_merge_window(lists[i], lists[i + 1], R, q, cap))
        lists = merged
        level += 1

    solution = _merge_exact(lists[0], lists[1], q) if len(lists) == 2 else None
    if solution is None:
        return Result(g.name, round(math.log2(q), 1), n, False, queries, s, False, False)

    # reconstruct D from the solution assignment and VERIFY against the protocol
    e_by_pos = dict(solution)
    D = [g.add(kC[i], g.scalar_mul(e_by_pos[i], G)) for i in range(n)]
    all_wrong = all(not g.equal(D[i], kC[i]) for i in range(n))
    proof = dleq.prove(g, ctx, k, pk, Cs, D, dleq.WeightMode.PER_ELEMENT)
    ok = oprf.client_verify_batch(g, pk, Cs, D, proof, dleq.WeightMode.PER_ELEMENT)
    return Result(g.name, round(math.log2(q), 1), n, True, queries, s, all_wrong, ok)
