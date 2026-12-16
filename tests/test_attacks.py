"""
Tests for the attack modules.

The important one is test_guard_fails_when_modes_are_identical. whole_batch_guard
returns ok = (PER_ELEMENT accepts) and not (WHOLE_BATCH accepts), and asserting
ok is True proves little on its own: a WHOLE_BATCH that rejected everything would
also pass. The original whole_batch_guard had exactly that defect -- it compared
errors against a batch that no longer existed, so it returned True regardless.

So the guard is checked both ways: it passes on a real forged batch, and it fails
when the two weight modes are aliased to each other. Together with
test_roundtrip, which checks both modes accept honest batches, that pins the
mode down as genuinely discriminating.

Run:  python tests/test_attacks.py   (or: python -m pytest tests/)
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pp.groups import ToyGroup
from pp import dleq
from pp.attacks import batch_soundness as bs, ktree, severity, omuf_steerable, tagging


def test_mitm_forgery_is_verified():
    """A reported success must be a forgery the real verifier accepts."""
    r = bs.mitm_attack(ToyGroup(20), c=2.0, seed=0)
    assert r.success, "no verified forgery at q=2^20, seed=0"
    assert r.both_wrong and r.proof_verifies
    assert r.e0 != 0 and r.e1 != 0
    # success must never outrun the verifier
    assert r.success == (r.both_wrong and r.proof_verifies)
    print("  mitm forgery verified, both answers wrong")


def test_guard_holds_on_a_real_forgery():
    """PER_ELEMENT accepts the forged batch; WHOLE_BATCH rejects it."""
    g = ToyGroup(22)
    res = bs.whole_batch_guard(g, seed=0)
    assert res.per_element_accepts, "PER_ELEMENT rejected its own forgery"
    assert not res.whole_batch_accepts, "WHOLE_BATCH accepted the forgery"
    assert res.ok
    print("  guard: accepted under PER_ELEMENT, rejected under WHOLE_BATCH")


def test_guard_fails_when_modes_are_identical():
    """The guard must be able to fail, or its passing means nothing.

    Alias WHOLE_BATCH to the PER_ELEMENT seed so the two modes agree, and the
    guard must report ok=False. Without this, a vacuous guard looks healthy.
    """
    g = ToyGroup(22)
    original = dleq._seed
    try:
        dleq._seed = lambda group, ctx, pk, blinded, evaluated, mode: original(
            group, ctx, pk, [], [], dleq.WeightMode.PER_ELEMENT)
        res = bs.whole_batch_guard(g, seed=0)
    finally:
        dleq._seed = original
    assert res.whole_batch_accepts, "aliasing did not make the modes agree"
    assert res.ok is False, "guard passed with the two modes made identical"
    # and the real behaviour is back
    assert bs.whole_batch_guard(g, seed=0).ok
    print("  guard fails when the modes are aliased, and recovers after")


def test_whole_batch_resists_a_native_grind():
    """Under WHOLE_BATCH the grind must not succeed at a sqrt(q) budget."""
    r = bs.whole_batch_native_attack(ToyGroup(20), budget_mult=4.0, seed=0)
    assert not r.success, "WHOLE_BATCH forged at a sqrt(q) budget"
    assert r.weight_evals <= r.budget_weight_evals
    assert r.expected_trials > r.trials, "budget should be far below ~q"
    print(f"  WHOLE_BATCH survived {r.trials} trials ({r.weight_evals} weight evals)")


def test_ktree_success_is_verified_and_leaf_evals_are_the_parameter():
    """Every ktree success is verified, and leaf_f_evals is n*list_size."""
    g = ToyGroup(20)
    for n in (2, 4, 8):
        r = ktree.attack(g, n, C=4.0, seed=0)
        assert r.success, f"no verified forgery at n={n}"
        assert r.all_wrong and r.proof_verifies
        # leaf_f_evals is a parameter, not a measurement: it must equal n*s
        assert r.leaf_f_evals == n * r.list_size
        # and the measured counters must actually have been incremented
        assert r.hash_evals >= r.leaf_f_evals
        assert r.group_ops > 0 and r.total_ops > r.leaf_f_evals
    print("  ktree n=2,4,8 verified; leaf_f_evals == n*list_size as documented")


def test_ktree_rejects_non_power_of_two():
    for n in (3, 6, 12):
        try:
            ktree.attack(ToyGroup(20), n, seed=0)
        except ValueError:
            continue
        raise AssertionError(f"n={n} should have been rejected")
    print("  ktree rejects non-powers of two")


def test_additive_error_is_not_recognizable():
    """The grindable error must not be recognizable at redemption."""
    r = severity.additive_not_recognizable(ToyGroup(20), seed=0)
    assert not r.recognizable
    assert not r.token_matches_honest_guess
    assert not r.token_matches_offset_guess
    assert not r.token_matches_any_random_r_guess
    # the client's token is not even valid at redemption
    assert not r.token_valid_at_redemption
    print("  additive error: not recognizable, and the token does not redeem")


def test_multiplicative_error_is_recognizable_but_never_accepted():
    """The recognizable error must fail the composite check in both delta modes."""
    for mode in ("uniform", "distinct"):
        r = severity.multiplicative_not_cancellable(
            ToyGroup(20), delta_mode=mode, budget_mult=4.0, seed=0)
        assert r.recognizable_at_redemption, f"{mode}: should be recognizable"
        assert not r.proof_verifies, f"{mode}: composite accepted a wrong batch"
        assert not r.grind_succeeded, f"{mode}: grind succeeded at sqrt(q)"
    print("  multiplicative error: recognizable, never accepted, grind fails")


def test_omuf_is_reproducible_and_discriminates():
    """Steerable hash wins; random-oracle hash does not. Same key every run."""
    g = ToyGroup(20)
    steer = omuf_steerable.run(g, n_targets=50, steerable=True, seed=0)
    assert steer.win and steer.verified == 50
    ro = omuf_steerable.run(g, n_targets=50, steerable=False, seed=0)
    assert not ro.win and ro.verified == 0
    # reproducible: the key is derived from random.Random(seed), not hash()
    again = omuf_steerable.run(g, n_targets=50, steerable=True, seed=0)
    assert again == steer
    print("  omuf: steerable wins, random oracle does not, run is reproducible")


def test_tagging_scenarios():
    """E1 is a guess, E2/E4 link everything, E3 aborts."""
    g = ToyGroup(24)
    n = 20
    e1 = tagging.run(g, n_users=n, scenario="E1", seed=0)
    assert e1.completed == n and e1.link_rate < 0.2, "E1 should be near 1/N"
    e2 = tagging.run(g, n_users=n, scenario="E2", seed=0)
    assert e2.completed == n and e2.link_rate == 1.0
    e3 = tagging.run(g, n_users=n, scenario="E3", seed=0)
    assert e3.completed == 0, "E3 clients should all abort"
    e4 = tagging.run(g, n_users=n, scenario="E4", seed=0)
    assert e4.completed == n and e4.link_rate == 1.0
    print("  tagging E1/E2/E3/E4 behave as the definition requires")


def test_experiments_are_reproducible():
    """Same seed, same result -- blinds come from the seeded rng, not secrets."""
    g = ToyGroup(20)
    assert bs.mitm_attack(g, seed=1) == bs.mitm_attack(g, seed=1)
    assert ktree.attack(g, 4, seed=1) == ktree.attack(g, 4, seed=1)
    print("  repeated runs with the same seed agree")


def _all():
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn()


if __name__ == "__main__":
    _all()
    print("attack tests: OK")
