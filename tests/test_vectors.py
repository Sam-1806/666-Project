"""
Known-answer test against RFC 9497 Appendix A.1.2.1
(VOPRF, ristretto255-SHA512, Test Vector 1, Batch Size 1).

This pins our implementation to the standard. If any of these fail, the bug is
in the group layer or the OPRF, not in the attacks.

Run:  python -m pytest tests/test_vectors.py   (or just: python tests/test_vectors.py)
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pp.groups import RistrettoGroup
from pp import oprf

# RFC 9497 A.1.2.1, Test Vector 1 (Batch Size 1)
TV = dict(
    seed=bytes.fromhex("a3" * 32),
    key_info=bytes.fromhex("74657374206b6579"),
    skSm="e6f73f344b79b379f1a0dd37e07ff62e38d9f71345ce62ae3a9bc60b04ccd909",
    pkSm="c803e2cc6b05fc15064549b5920659ca4a77b2cca6f04f6b357009335476ad4e",
    Input=bytes.fromhex("00"),
    Blind=int.from_bytes(bytes.fromhex(
        "64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706"), "little"),
    BlindedElement="863f330cc1a1259ed5a5998a23acfd37fb4351a793a5b3c090b642ddc439b945",
    EvaluationElement="aa8fa048764d5623868679402ff6108d2521884fa138cd7f9c7669a9a014267e",
)


def test_vectors():
    g = RistrettoGroup()

    sk, pk = oprf.derive_key_pair(g, TV["seed"], TV["key_info"])
    assert (sk % g.order).to_bytes(32, "little").hex() == TV["skSm"], "skSm mismatch"
    assert g.serialize(pk).hex() == TV["pkSm"], "pkSm mismatch"

    br = oprf.blind(g, TV["Input"], r=TV["Blind"])
    assert g.serialize(br.blinded_element).hex() == TV["BlindedElement"], "BlindedElement mismatch"

    evaluated = g.scalar_mul(sk, br.blinded_element)
    assert g.serialize(evaluated).hex() == TV["EvaluationElement"], "EvaluationElement mismatch"

    # full round trip: the token we finalize must verify server-side
    token = oprf.finalize(g, TV["Input"], br.blind, evaluated)
    assert oprf.verify_finalize(g, sk, TV["Input"], token), "round-trip verify failed"

    print("RFC 9497 VOPRF ristretto255-SHA512 TV1: ALL MATCH")


if __name__ == "__main__":
    test_vectors()
