# Soundness of Batched Proofs in Privacy Pass — code

Implementation and experiments for the CS 666 project. The code mirrors the
report: it implements Privacy Pass (VOPRF) issuance, then breaks and restores
each safeguard and measures what happens.

## Setup

```bash
# 1. install libsodium (the only external dependency)
brew install libsodium          # macOS
# sudo apt-get install libsodium23   # Debian/Ubuntu

# 2. check the implementation against the official RFC 9497 test vector
python tests/test_vectors.py
python tests/test_roundtrip.py
```

If the vector test prints `ALL MATCH`, the crypto is correct and everything
else will run.

## Layout

```
pp/
  groups.py      Group interface + two backends:
                   RistrettoGroup  (real group, libsodium, RFC-9497-validated)
                   ToyGroup        (prime order ~2^20..2^26, for the attacks)
  oprf.py        VOPRF issuance: DeriveKeyPair, Blind, BlindEvaluate, Finalize, Verify
  dleq.py        single + batched Chaum-Pedersen DLEQ
                   WeightMode.PER_ELEMENT  = RFC 9497 as written (the gap)
                   WeightMode.WHOLE_BATCH  = our repaired variant
  attacks/
    tagging.py          malicious-key deanonymization (E1-E4)
    batch_soundness.py  meet-in-the-middle forgery of a batch proof
    omuf_steerable.py   one-more-forgery when HashToGroup is steerable
tests/           RFC vector KAT + round-trip
experiments/     runnable scripts that print the tables / write CSVs
```

The same `oprf.py` / `dleq.py` run unchanged on the real group and the toy
group — only the `Group` object changes. That is what lets the attacks be
demonstrated in a small group where they are feasible, using the identical code
path that serves the real group.

## Experiments → report sections

| Run | Shows | Report section |
|-----|-------|----------------|
| `python tests/test_vectors.py` | implementation matches RFC 9497 | Implementation |
| `python experiments/run_tagging.py` | per-user keys deanonymize; DLEQ alone doesn't stop it | Unlinkability / key consistency |
| `python experiments/run_batch_soundness.py` | both-wrong batch verifies; cost ~√q (per-element weights, n=2) | Batch soundness (main result) |
| `python experiments/run_ktree_scaling.py` | cost vs batch size n (Wagner k-tree); extrapolation to real groups | Batch soundness (scaling + figure) |
| `python experiments/run_omuf.py` | one issuance forges many tokens if HashToGroup is steerable | Appendix A |

## Results we get

- **Tagging (ristretto255, N=20):** E1 link rate 0.05 (= 1/N, a guess); E2 and
  E4 link rate 1.0; E3 all clients abort. The DLEQ proof blocks the attack only
  when every client is shown the *same* public key — the per-element proof is a
  local check, so a per-user public key (E4) defeats it. This is the
  key-consistency point, measured.
- **Batch soundness:** under PER_ELEMENT weights a cheating issuer finds a
  batch where *both* answers are wrong yet the composite proof verifies, in
  ~2√q hashes (≈9k at q≈2²⁴). Under WHOLE_BATCH the same forgery is rejected.
- **OMUF:** steerable `H(t)=t·G` → 50 valid tokens from 1 issuance; random-oracle
  hash → 0. The random oracle on HashToGroup, not the group, is what stops it.

## Batch size scaling (the headline result)

`run_ktree_scaling.py` mounts the attack for n = 2, 4, 8, 16 via Wagner's
k-tree. Measured cost (toy groups) tracks n * q^{1/(1+log2 n)}, i.e. it DROPS as
the batch grows — e.g. at q=2^24 the cost falls 32768 -> 4096 -> 2048 from
n=2 -> 4 -> 8. Every measured point is a verified both-wrong forgery.

Extrapolated to real groups (log2 of attack work):

| n | ristretto255 (2^252) | P-384 (2^384) |
|---|---|---|
| 2  | 2^127 | 2^193 |
| 8  | 2^66  | 2^99  |
| 64 | 2^42  | 2^61  |

So for small batches the attack is infeasible in real groups, but the security
margin erodes as n grows — a concrete argument for bounding batch size, which is
exactly what the batched-tokens draft must get right. See
`results/ktree_cost_vs_n.png` and `results/ktree_extrapolation.png`.

## Next

- The WHOLE_BATCH soundness proof is written in the report; the code here is its
  empirical counterpart. Optionally pin DLEQ to the official RFC 9497 Proof vector.
