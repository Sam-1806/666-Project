# Project log

Record every decision and every thing that didn't work — the report asks for this.

## 2026-12-16 — initial scaffold
- Decided on one `Group` interface with two backends (ristretto255 via libsodium
  ctypes; toy Schnorr group p=2q+1). Reason: run the *same* OPRF/DLEQ/attack code
  on the real group and on a small group where attacks are feasible.
- pynacl's bundled libsodium was built WITHOUT ristretto255; use system libsodium
  (`brew install libsodium`) via ctypes instead.
- Validated against RFC 9497 A.1.2.1 (VOPRF ristretto255-SHA512, TV1):
  HashToGroup, BlindedElement, EvaluationElement, skSm (DeriveKeyPair), pkSm all match.
- Implemented batched DLEQ with two weight modes: PER_ELEMENT (RFC as written),
  WHOLE_BATCH (seed binds the whole batch).
- Attacks working:
  - tagging E1/E2/E3/E4 → link rates 0.05 / 1.0 / abort / 1.0 on ristretto255.
  - batch_soundness MITM → both-wrong batch verifies, ~2√q queries, 5/5 trials
    at q≈2^20..2^26. WHOLE_BATCH rejects the forged batch.
  - omuf_steerable → 50 forgeries from 1 issuance (steerable), 0 (random oracle).

## 2026-12-16 — batch size n>2 (Wagner k-tree)
- Added pp/attacks/ktree.py: n-way k-sum via Wagner k-tree (signed-window merges
  + exact final MITM). n must be a power of 2. Every success verified against the
  real protocol.
- Measured cost ~ n*q^{1/(1+log2 n)} (toy groups): at q=2^24, cost 32768/4096/2048
  for n=2/4/8. Cost drops as batch grows — this is the degradation result.
- Extrapolation: ristretto255 n=2 -> 2^127 (at the 128-bit floor), n=8 -> 2^66;
  P-384 n=2 -> 2^193. Margin erodes with n -> argues for bounding batch size.
- Figures: results/ktree_cost_vs_n.png, results/ktree_extrapolation.png.
- Note: cost-vs-n curve flattens at n=16 for the smallest toy q because list size
  hits its floor (q^{1/5} is tiny at q=2^20); not a real effect, just toy scale.

## TODO / open
- batch size n>2 (Wagner k-tree) + cost-vs-n plot; extrapolate to P-384/ristretto.
- get the official Proof/Output fields of TV1 to also KAT the DLEQ (currently
  DLEQ is checked by round-trip + tamper-rejection, not against a vector).
- confirm JKK14 citation / exact theorem before the report cites it.
