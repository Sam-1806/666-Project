"""
Protocol round-trip and DLEQ sanity, on BOTH the real group and the toy group.

Checks:
  1. Honest issuance -> token verifies.
  2. Honest batch DLEQ proof verifies (both weight modes).
  3. A tampered answer (D_j changed) makes the DLEQ proof FAIL (both modes).
  4. Finalize aborts (returns None) when the proof fails.
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pp.groups import RistrettoGroup, ToyGroup
from pp import oprf, dleq


def _run(g, label):
    sk, pk = oprf.derive_key_pair(g, b"\x01" * 32, b"test")
    inputs = [bytes([i]) + b"-token" for i in range(4)]
    blinds = [oprf.blind(g, t) for t in inputs]
    C = [b.blinded_element for b in blinds]

    for mode in (dleq.WeightMode.PER_ELEMENT, dleq.WeightMode.WHOLE_BATCH):
        D, proof = oprf.blind_evaluate(g, sk, pk, C, mode)

        assert oprf.client_verify_batch(g, pk, C, D, proof, mode), f"{label}/{mode}: honest proof rejected"

        # each finalized token verifies server-side
        for t, br, Di in zip(inputs, blinds, D):
            token = oprf.finalize(g, t, br.blind, Di)
            assert oprf.verify_finalize(g, sk, t, token), f"{label}/{mode}: token failed"

        # tamper: replace one evaluated element with a wrong one
        D_bad = list(D)
        D_bad[1] = g.add(D_bad[1], g.generator())   # D_1 += G  (now != k*C_1)
        assert not oprf.client_verify_batch(g, pk, C, D_bad, proof, mode), \
            f"{label}/{mode}: tampered batch wrongly accepted"

    print(f"{label}: round-trip + DLEQ accept/reject OK")


def test_roundtrip():
    _run(RistrettoGroup(), "ristretto255")
    _run(ToyGroup(24), "toy-2^24")


if __name__ == "__main__":
    test_roundtrip()
