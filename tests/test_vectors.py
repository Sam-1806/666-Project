"""
Known-answer test against RFC 9497 Appendix A.1.2 (VOPRF, ristretto255-SHA512).

All three published vectors, pinned on every field the RFC gives:

    skSm, pkSm          DeriveKeyPair
    BlindedElement      Blind
    EvaluationElement   BlindEvaluate
    Output              Finalize, including its DST
    Proof               GenerateProof with the vector's ProofRandomScalar,
                        which also pins ComputeComposites, the Challenge
                        transcript and proof serialization

A.1.2.3 is the one that matters. It is the only published vector with batch
size above 1, so it is the only one that exercises ComputeComposites over more
than one pair. With its Proof pinned, "PER_ELEMENT is RFC 9497 as written" is
checked rather than asserted, which is what makes the batch-soundness result a
statement about the standard construction and not about this code.

Run:  python tests/test_vectors.py   (or: python -m pytest tests/)
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pp.groups import RistrettoGroup
from pp import oprf, dleq

# ---- RFC 9497 A.1.2, shared key material -------------------------------
SEED = bytes.fromhex("a3" * 32)
KEY_INFO = bytes.fromhex("74657374206b6579")
SK_SM = "e6f73f344b79b379f1a0dd37e07ff62e38d9f71345ce62ae3a9bc60b04ccd909"
PK_SM = "c803e2cc6b05fc15064549b5920659ca4a77b2cca6f04f6b357009335476ad4e"

# ---- the three vectors -------------------------------------------------
# Each field that the RFC gives as a comma-separated list is a list here, one
# entry per batch item. Proof and ProofRandomScalar are per-batch, not per-item.
VECTORS = [
    dict(
        name="A.1.2.1 Test Vector 1, Batch Size 1",
        Input=["00"],
        Blind=["64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706"],
        BlindedElement=["863f330cc1a1259ed5a5998a23acfd37fb4351a793a5b3c090b642ddc439b945"],
        EvaluationElement=["aa8fa048764d5623868679402ff6108d2521884fa138cd7f9c7669a9a014267e"],
        ProofRandomScalar="222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e",
        Proof="ddef93772692e535d1a53903db24367355cc2cc78de93b3be5a8ffcc6985dd06"
              "6d4346421d17bf5117a2a1ff0fcb2a759f58a539dfbe857a40bce4cf49ec600d",
        Output=["b58cfbe118e0cb94d79b5fd6a6dafb98764dff49c14e1770b566e42402da1a7d"
                "a4d8527693914139caee5bd03903af43a491351d23b430948dd50cde10d32b3c"],
    ),
    dict(
        name="A.1.2.2 Test Vector 2, Batch Size 1",
        Input=["5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"],
        Blind=["64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706"],
        BlindedElement=["cc0b2a350101881d8a4cba4c80241d74fb7dcbfde4a61fde2f91443c2bf9ef0c"],
        EvaluationElement=["60a59a57208d48aca71e9e850d22674b611f752bed48b36f7a91b372bd7ad468"],
        ProofRandomScalar="222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e",
        Proof="401a0da6264f8cf45bb2f5264bc31e109155600babb3cd4e5af7d181a2c9dc0a"
              "67154fabf031fd936051dec80b0b6ae29c9503493dde7393b722eafdf5a50b02",
        Output=["8a9a2f3c7f085b65933594309041fc1898d42d0858e59f90814ae90571a6df60"
                "356f4610bf816f27afdd84f47719e480906d27ecd994985890e5f539e7ea74b6"],
    ),
    dict(
        name="A.1.2.3 Test Vector 3, Batch Size 2",
        Input=["00",
               "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"],
        Blind=["64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706",
               "222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e"],
        BlindedElement=["863f330cc1a1259ed5a5998a23acfd37fb4351a793a5b3c090b642ddc439b945",
                        "90a0145ea9da29254c3a56be4fe185465ebb3bf2a1801f7124bbbadac751e654"],
        EvaluationElement=["aa8fa048764d5623868679402ff6108d2521884fa138cd7f9c7669a9a014267e",
                           "cc5ac221950a49ceaa73c8db41b82c20372a4c8d63e5dded2db920b7eee36a2a"],
        ProofRandomScalar="419c4f4f5052c53c45f3da494d2b67b220d02118e0857cdbcf037f9ea84bbe0c",
        Proof="cc203910175d786927eeb44ea847328047892ddf8590e723c37205cb74600b0a"
              "5ab5337c8eb4ceae0494c2cf89529dcf94572ed267473d567aeed6ab873dee08",
        Output=["b58cfbe118e0cb94d79b5fd6a6dafb98764dff49c14e1770b566e42402da1a7d"
                "a4d8527693914139caee5bd03903af43a491351d23b430948dd50cde10d32b3c",
                "8a9a2f3c7f085b65933594309041fc1898d42d0858e59f90814ae90571a6df60"
                "356f4610bf816f27afdd84f47719e480906d27ecd994985890e5f539e7ea74b6"],
    ),
]


def _scalar_le(hex_str: str) -> int:
    """RFC 9497 serializes ristretto255 scalars little-endian."""
    return int.from_bytes(bytes.fromhex(hex_str), "little")


def serialize_proof(group, proof: dleq.Proof) -> bytes:
    """RFC 9497 Section 2.2.1: proof = SerializeScalar(c) || SerializeScalar(s)."""
    n = 32
    return (proof.c % group.order).to_bytes(n, "little") + \
           (proof.s % group.order).to_bytes(n, "little")


def check_vector(group, sk, pk, tv) -> None:
    inputs = [bytes.fromhex(x) for x in tv["Input"]]
    blinds = [_scalar_le(x) for x in tv["Blind"]]

    # Blind
    blinded = [oprf.blind(group, t, r=r).blinded_element for t, r in zip(inputs, blinds)]
    for i, (C, want) in enumerate(zip(blinded, tv["BlindedElement"])):
        assert group.serialize(C).hex() == want, \
            f"{tv['name']}: BlindedElement[{i}] mismatch"

    # BlindEvaluate
    evaluated = [group.scalar_mul(sk, C) for C in blinded]
    for i, (D, want) in enumerate(zip(evaluated, tv["EvaluationElement"])):
        assert group.serialize(D).hex() == want, \
            f"{tv['name']}: EvaluationElement[{i}] mismatch"

    # Finalize -> Output  (pins the Finalize DST: "Finalize" appended bare)
    for i, (t, r, D, want) in enumerate(zip(inputs, blinds, evaluated, tv["Output"])):
        out = oprf.finalize(group, t, r, D)
        assert out.hex() == want, (
            f"{tv['name']}: Output[{i}] mismatch\n"
            f"  got  {out.hex()}\n  want {want}"
        )
        # and the server must accept the token it just defined
        assert oprf.verify_finalize(group, sk, t, out), \
            f"{tv['name']}: Output[{i}] did not verify server-side"

    # GenerateProof -> Proof  (pins ComputeComposites + Challenge + serialization)
    # PER_ELEMENT is RFC 9497 ComputeComposites as written; this is the assertion
    # that makes that claim checkable, and for Test Vector 3 it is checked over a
    # real batch of two.
    proof = dleq.prove(
        group, oprf.context_string(group), sk, pk, blinded, evaluated,
        dleq.WeightMode.PER_ELEMENT, r=_scalar_le(tv["ProofRandomScalar"]),
    )
    got = serialize_proof(group, proof).hex()
    assert got == tv["Proof"], (
        f"{tv['name']}: Proof mismatch\n  got  {got}\n  want {tv['Proof']}"
    )

    # the proof the RFC publishes must also verify under our verifier
    assert oprf.client_verify_batch(
        group, pk, blinded, evaluated, proof, dleq.WeightMode.PER_ELEMENT), \
        f"{tv['name']}: RFC proof rejected by client_verify_batch"

    print(f"  {tv['name']}: batch={len(inputs)} "
          f"BlindedElement/EvaluationElement/Output/Proof ALL MATCH")


def test_vectors():
    g = RistrettoGroup()

    sk, pk = oprf.derive_key_pair(g, SEED, KEY_INFO)
    assert (sk % g.order).to_bytes(32, "little").hex() == SK_SM, "skSm mismatch"
    assert g.serialize(pk).hex() == PK_SM, "pkSm mismatch"
    print("RFC 9497 A.1.2 VOPRF ristretto255-SHA512 -- skSm, pkSm match")

    for tv in VECTORS:
        check_vector(g, sk, pk, tv)

    print("RFC 9497 VOPRF ristretto255-SHA512 TV1, TV2, TV3: ALL MATCH")


if __name__ == "__main__":
    test_vectors()
