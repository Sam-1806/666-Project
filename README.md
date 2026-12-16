# Soundness of Batched Proofs in Privacy Pass — code

This is the **original scope** of the CS 666 project, which was narrowed before
submission. The submitted report, _Unforgeability and Unlinkability of Privacy
Pass, Stated as Games_, is definitional work and does **not** cover the
batch-soundness study here.

## The result

**A cheating issuer can get a batch of answers accepted in which every single
answer is wrong, for about √q work instead of the q that the soundness bound
leads you to expect.** Deriving the proof's seed from the whole batch fixes it.

### How it works

The notation: The issuer's key is `k`, published as `pk = k·G`. A client
blinds its input to `C_i = r_i · HashToGroup(t_i)`, keeping `r_i` secret, and
the issuer is supposed to return `D_i = k·C_i`. To prove with one proof that it
used the same `k` across a batch of `n` answers, the verifier collapses the
batch into a single pair using weights `d_i`:

```
M = Σ d_i·C_i        Z = Σ d_i·D_i        accept iff  Z = k·M
```

Now suppose some answers are wrong. The check still passes whenever the
weighted errors happen to cancel. Writing a wrong answer as
`D_i = k·C_i + e_i·G`, that is the single condition

```
Σ d_i·e_i ≡ 0   (mod q)
```

**The gap is in where the `d_i` come from.** RFC 9497 derives the seed from
`pk` alone. So `d_i` depends only on position `i` and its own pair
`(C_i, D_i)` — never on any other position. The positions are therefore
independent, and the issuer can work on them separately instead of all at once.

At batch size 2 that is a classic meet-in-the-middle. Store `(d_0·e_0) mod q`
for many choices of `e_0`, then try many `e_1` and look for `−(d_1·e_1) mod q`
in the table. A hit is a forgery, found in about **2√q** hashes.

### The fix

Derive the seed from every `(C_j, D_j)` in the batch, not from `pk`
(`WeightMode.WHOLE_BATCH`). Changing any one answer now changes _every_ weight,
so the positions can no longer be attacked separately and each attempt is an
independent 1-in-q guess.

Checked two ways: the forged batch is rejected, and re-running the search
natively under `WHOLE_BATCH` fails at a 4√q budget at every group size.

### What it does not give the issuer

The forgery breaks **soundness** — the client accepts a proof of something
false. It does _not_ let the issuer recognize those tokens at redemption.

There are only two ways to make an answer wrong, and they fail for opposite
reasons:

| wrong answer                        | can the issuer search for it?                                        | can it recognize the token later?                             |
| ----------------------------------- | -------------------------------------------------------------------- | ------------------------------------------------------------- |
| additive, `D_i = k·C_i + e_i·G`     | **yes** — the condition above is linear in `e_i`                     | **no** — the client's token depends on its secret blind `r_i` |
| multiplicative, `D_i = (k+δ_i)·C_i` | **no** — cancelling would need discrete logs of client-chosen points | **yes** — the blind cancels out                               |

So the error it can search for is the one it cannot recognize, and the error it
can recognize is the one it cannot search for. `run_severity.py` measures both
directions; `pp/attacks/severity.py` gives the argument.

One more limit on the damage: the `C_i` are chosen by the client and are fresh
in every session, so the search is **not amortizable**. The issuer pays the
full cost for every batch and nothing carries over to the next client.

## Quick start

```bash
brew install libsodium            # macOS; apt-get install libsodium23 on Debian,
                                  # dnf install libsodium on Fedora
python -m pip install matplotlib  # plots for run_ktree_scaling.py only
./run_all.sh
```

pynacl's bundled libsodium is built **without** ristretto255 and will not work;
the system library is required. If it is missing, `tests/test_vectors.py` fails
first with `OSError: libsodium not found` — `pp/groups.py` loads it through
`ctypes` at import, searching `find_library("sodium")` then `/opt/homebrew/lib`,
`/usr/local/lib` and `/usr/lib/x86_64-linux-gnu`.

Tests also run under `python -m pytest tests/` (13 tests).

## Limitations

Read these before the numbers.

- **The toy groups are tiny.** Four data points, `q` from 2^20 to 2^26 — six
  bits — carrying a scaling claim extrapolated to 2^252. That is a large
  extrapolation in the exponent and the measured range cannot confirm it.
- **The extrapolation is asymptotic**, with the tuning constant dropped. The
  measured points use `C = 4.0`; `ktree_extrapolation.csv` carries both as
  `log2_work` and `log2_work_with_C`, differing by 2 bits.
- **`oprf.py` and `dleq.py` are shared between the real and toy groups, but the
  hashing is not.** `ToyGroup.hash_to_group` is an ad-hoc square-the-digest
  construction, not RFC 9380 `expand_message_xmd`. The protocol code path is
  identical; the group primitives are not.
- **RFC 9497 §7.2.1 already states** there is no security analysis for this
  VOPRF with multiple keys or with batching. This exhibits a concrete gap in
  something explicitly unanalyzed, which is less than breaking something
  believed secure.

## What the vector test pins

`tests/test_vectors.py` checks RFC 9497 Appendix A.1.2 (VOPRF,
ristretto255-SHA512) — all three published vectors — on `skSm`, `pkSm`,
`BlindedElement`, `EvaluationElement`, `Output` and `Proof`.

A.1.2.3 is the load-bearing one: the only published vector with batch size above
1, so the only one that exercises `ComputeComposites` over more than one pair.
With its `Proof` pinned, "`PER_ELEMENT` is RFC 9497 as written" is checked
rather than asserted, which is what makes the result above a statement about the
standard construction. Passing this test does not mean everything else works.

## Bigger batches make the attack cheaper

For `n > 2` the same condition `Σ d_i·e_i ≡ 0` becomes an n-way k-sum problem:
pick one value from each of `n` lists so that they sum to zero. Wagner's k-tree
algorithm solves that with lists of about `q^{1/(1+log₂ n)}` entries, so the
work goes _down_ as the batch grows. That is the security-relevant part — a
larger batch weakens the proof, which is an argument for bounding batch size.

Two caveats about the numbers, both of which the scripts label.

**`leaf_f_evals` is a parameter, not a measurement.** It is `n × list_size`, and
this module _chooses_ `list_size` as `C · q^{1/(1+log₂ n)}`. Quoting it as a
measured cost and then observing that it tracks `n · q^{1/(1+log₂ n)}` would be
circular. `total_ops` — hashes, group operations and merge candidates, counted
during the run — is the real measurement.

**The measured total is not monotone in n.** At q=2^24 it runs
114883 / 12694 / 9775 / 13911 for n = 2/4/8/16: lowest near n=8, rising again at
16, because merge work grows as leaf work falls. The leaf term on its own does
fall monotonically, as Wagner predicts.

So what these runs establish is the **success rate**: the attack works at the
list size Wagner predicts. The cost follows from that list size by
construction; that the size is _enough_ does not, and that is the part worth
reporting.

**Memory matters as much as work.** At n=64 on ristretto255 the attack needs
2^42 operations but also 2^36 entries per list — roughly 2^41 bytes, terabyte
scale — and 2^42 entries if all `n` lists are held at once, as this
implementation does. A work figure without a memory figure is not a security
claim. See `results/ktree_memory.png`.

## Layout

```
pp/
  groups.py      Group interface: RistrettoGroup (libsodium) + ToyGroup
  oprf.py        VOPRF issuance per RFC 9497
  dleq.py        batched Chaum-Pedersen DLEQ
                   PER_ELEMENT = RFC 9497 as written (the gap)
                   WHOLE_BATCH = the repair
  attacks/
    batch_soundness.py  meet-in-the-middle forgery, n=2, plus the repair
    ktree.py            the same for n > 2, via Wagner's k-tree
    severity.py         whether the gap yields a tagging channel (it does not)
    tagging.py          malicious-key deanonymization (E1-E4)
    omuf_steerable.py   one-more-forgery with a steerable HashToGroup
tests/           RFC vectors, round-trip, attacks
experiments/     scripts that print the tables and write results/*.csv
```

All experiments are seeded; repeated runs are byte-identical. `success` means a
**verified** forgery everywhere — wrong answers _and_ a proof the real verifier
accepts. Bare collisions are reported separately and do not count. Current
numbers live in `results/*.csv`; the figures quoted above come from there.

One caveat on the headline table: at q=2^24 the attack lands 4/5 rather than
5/5. That is ordinary birthday variance, not a failure — at `c=2.0` the expected
collision count is 4, so `P(miss) = e⁻⁴ ≈ 1.8%`.

## Controls

These confirm the definitions are not vacuous. They are not findings.

- **Tagging (ristretto255, N=20):** E1 link rate 0.05 (= 1/N, a guess); E2 and
  E4 1.0; E3 all clients abort. A DLEQ proof binds the response only to the key
  _this_ client was shown, so a per-user public key defeats it while every proof
  still verifies — which is why key consistency sits outside the issuance
  protocol.
- **OMUF:** steerable `H(t) = t·G` → 50 tokens from 1 issuance; random-oracle
  hash → 0. The challenger reports a win exactly when it should.

## Next

- Separate leaf cost from merge cost over a wider range of n and q, to settle
  whether the measured optimum near n=8 is an artifact of the window schedule.
- Larger toy groups, to shorten the extrapolation.
