"""
The same forgery for batch size n > 2, via Wagner's k-tree.

The issuer sets D_i = k*C_i + e_i*G for every i and needs

    sum_i d_i * e_i == 0  (mod q)

Writing f_i(e_i) = d_i(e_i) * e_i mod q, that is the n-way k-sum problem: pick
one value from each of n lists so they sum to 0 mod q. Wagner solves it with
lists of size ~ q^{1/(1+log2 n)}, so leaf work is ~ n * q^{1/(1+log2 n)}, which
falls as n grows. n must be a power of two.

Reading the numbers this reports. leaf_f_evals is n * list_size, and list_size
is set to C * q^{1/(1+log2 n)} here, so it is the parameter rather than a
measurement; calling it measured cost and then noting that it tracks
n * q^{1/(1+log2 n)} would be circular. predicted_leaf_f_evals is the same
formula with C dropped, so the two differ by C. The measured counters are
hash_evals, group_ops, merge_examined, merge_emitted and total_ops.

What these runs do establish is the success rate: the attack works at the
Wagner-predicted list size. The cost follows from that size by construction;
that the size suffices does not.

C = 4.0 and cap = 8*list_size are tuning constants. C sets the vertical offset
of the curve, not its shape. The cap bounds memory and can make a run fail that
a longer intermediate list would have solved, but it cannot affect
leaf_f_evals, which is fixed before any merge happens.

Every success is checked against client_verify_batch.
"""
from __future__ import annotations

import bisect
import math
import random
from dataclasses import dataclass, field
from typing import List, Tuple

from ..groups import Group
from .. import oprf, dleq

Entry = Tuple[int, Tuple[Tuple[int, int], ...]]   # (value mod q, ((pos,e),...))


@dataclass
class Counters:
    """Work actually performed, as opposed to work parameterized."""
    hash_evals: int = 0       # dleq.weight calls == f_i evaluations
    group_ops: int = 0        # scalar_mul + add
    merge_examined: int = 0   # candidate pairs examined, all merge levels
    merge_emitted: int = 0    # entries emitted, all merge levels
    per_level_emitted: List[int] = field(default_factory=list)


def _signed(v: int, q: int) -> int:
    return v - q if v > q // 2 else v


def _merge_window(A: List[Entry], B: List[Entry], R: int, q: int, cap: int,
                  ctr: Counters) -> List[Entry]:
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
                ctr.merge_examined += 1
                bv, ba = B[j]
                out.append(((av + bv) % q, aa + ba))
                ctr.merge_emitted += 1
                if len(out) >= cap:
                    return out
    return out


def _merge_exact(A: List[Entry], B: List[Entry], q: int, ctr: Counters):
    """Find one pair summing to exactly 0 mod q."""
    index = {}
    for bv, ba in B:
        ctr.merge_examined += 1
        index.setdefault(bv, ba)
    for av, aa in A:
        ctr.merge_examined += 1
        hit = index.get((-av) % q)
        if hit is not None:
            return aa + hit
    return None


@dataclass
class Result:
    group: str
    q_bits: float
    n: int
    success: bool                  # VERIFIED forgery: all answers wrong AND proof accepts
    solution_found: bool           # the bare k-sum solution -- strictly weaker
    # --- parameter, not a measurement (see module docstring) ---
    leaf_f_evals: int              # n * list_size, chosen before the attack runs
    predicted_leaf_f_evals: int    # n * q^{1/(1+log2 n)}, constant dropped
    list_size: int
    # --- actually measured ---
    hash_evals: int
    group_ops: int
    merge_examined: int
    merge_emitted: int
    total_ops: int
    per_level_emitted: List[int]
    # --- verification ---
    all_wrong: bool
    proof_verifies: bool


def predicted_work(n: int, q: int) -> float:
    """Wagner's prediction for total leaf work, tuning constant dropped."""
    a = math.log2(n)
    return n * q ** (1.0 / (1.0 + a))


def predicted_list_size(n: int, q: int) -> float:
    """Wagner's prediction for the size of ONE list (the memory figure)."""
    a = math.log2(n)
    return q ** (1.0 / (1.0 + a))


def attack(group: Group, n: int, C: float = 4.0, seed: int = 0) -> Result:
    if n & (n - 1) != 0:
        raise ValueError("n must be a power of two")
    g = group
    q = g.order
    ctx = oprf.context_string(g)
    rng = random.Random(seed)
    a = int(math.log2(n))
    ctr = Counters()

    k, pk = oprf.derive_key_pair(g, b"cheat-issuer", b"pp")
    G = g.generator()
    s_bytes = dleq.per_element_seed(g, ctx, pk)

    # client's blinded batch of size n
    # Blinds come from the seeded rng, not `secrets`, so a seed reproduces the run.
    Cs = [oprf.blind(g, f"t{i}".encode(), r=rng.randrange(1, q)).blinded_element
          for i in range(n)]
    kC = [g.scalar_mul(k, C_i) for C_i in Cs]
    ctr.group_ops += n

    # list size target and shrinking window schedule.
    # C is a tuning constant; cap bounds memory and alters the success profile.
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
            ctr.group_ops += 2
            d = dleq.weight(g, ctx, s_bytes, i, Cs[i], D)
            ctr.hash_evals += 1
            lst.append(((d * e) % q, ((i, e),)))
        return lst

    lists = [leaf(i) for i in range(n)]
    leaf_f_evals = n * s          # == ctr.hash_evals at this point, by construction

    # k-tree: merge adjacent pairs level by level
    level = 0
    while len(lists) > 2:
        R = windows[level] if level < len(windows) else max(1, s)
        merged = []
        before = ctr.merge_emitted
        for i in range(0, len(lists), 2):
            merged.append(_merge_window(lists[i], lists[i + 1], R, q, cap, ctr))
        ctr.per_level_emitted.append(ctr.merge_emitted - before)
        lists = merged
        level += 1

    solution = _merge_exact(lists[0], lists[1], q, ctr) if len(lists) == 2 else None

    def _result(success, solution_found, all_wrong, verifies):
        return Result(
            group=g.name, q_bits=round(math.log2(q), 1), n=n,
            success=success, solution_found=solution_found,
            leaf_f_evals=leaf_f_evals,
            predicted_leaf_f_evals=int(predicted_work(n, q)),
            list_size=s,
            hash_evals=ctr.hash_evals, group_ops=ctr.group_ops,
            merge_examined=ctr.merge_examined, merge_emitted=ctr.merge_emitted,
            total_ops=ctr.hash_evals + ctr.group_ops + ctr.merge_examined,
            per_level_emitted=list(ctr.per_level_emitted),
            all_wrong=all_wrong, proof_verifies=verifies,
        )

    if solution is None:
        return _result(False, False, False, False)

    # reconstruct D from the solution assignment and VERIFY against the protocol
    e_by_pos = dict(solution)
    D = [g.add(kC[i], g.scalar_mul(e_by_pos[i], G)) for i in range(n)]
    ctr.group_ops += 2 * n
    all_wrong = all(not g.equal(D[i], kC[i]) for i in range(n))
    proof = dleq.prove(g, ctx, k, pk, Cs, D, dleq.WeightMode.PER_ELEMENT)
    ok = oprf.client_verify_batch(g, pk, Cs, D, proof, dleq.WeightMode.PER_ELEMENT)
    return _result(all_wrong and ok, True, all_wrong, ok)
