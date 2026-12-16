"""
Does the batch-soundness gap give the issuer a tagging channel?

Checks both shapes of error against the protocol: additive D_i = k*C_i + e_i*G,
which the attack can grind but the issuer cannot recognise, and multiplicative
D_i = (k+delta_i)*C_i, which it can recognise but cannot get past the composite
check. See pp/attacks/severity.py for the argument.

Writes results/severity.csv.
"""
import sys, os, csv

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RESULTS = os.path.join(ROOT, "results")
sys.path.insert(0, ROOT)

from pp.groups import ToyGroup, RistrettoGroup, TOY_PARAMS
from pp.attacks import severity


def main():
    os.makedirs(RESULTS, exist_ok=True)
    rows = []

    print("DIRECTION 1 -- additive error D_i = k*C_i + e_i*G")
    print("The error the attack can actually grind. Can the issuer recognize it?\n")
    print(f"{'group':<22}{'honest guess':>14}{'r=1 guess':>12}"
          f"{'256 r-guesses':>15}{'recognizable':>14}{'token redeems':>15}")
    for g in (ToyGroup(20), ToyGroup(24), RistrettoGroup()):
        r = severity.additive_not_recognizable(g, seed=0)
        print(f"{r.group:<22}{str(r.token_matches_honest_guess):>14}"
              f"{str(r.token_matches_offset_guess):>12}"
              f"{str(r.token_matches_any_random_r_guess):>15}"
              f"{str(r.recognizable):>14}"
              f"{str(r.token_valid_at_redemption):>15}")
        rows.append(dict(direction="additive", group=r.group, delta_mode="-",
                         recognizable=r.recognizable,
                         proof_verifies=True,
                         grind_succeeded="n/a",
                         note="offset depends on the client's secret blind r"))
    print("\n  Not recognizable. N_i = k*P_i + (r_i^-1 * e_i)*G and the issuer does")
    print("  not have r_i, so the offset is unpredictable. The client's token also")
    print("  fails the issuer's own redemption check: the forged batch destroys the")
    print("  client's tokens rather than tagging them.\n")

    print("DIRECTION 2 -- multiplicative error D_i = (k+delta_i)*C_i")
    print("The error the issuer CAN recognize. Can it get the batch accepted?\n")
    print(f"{'group':<22}{'deltas':>10}{'recognizable':>14}{'proof verifies':>16}"
          f"{'grind budget':>14}{'grind won':>11}")
    for bits in sorted(TOY_PARAMS):
        g = ToyGroup(bits)
        for mode in ("uniform", "distinct"):
            r = severity.multiplicative_not_cancellable(g, delta_mode=mode,
                                                        budget_mult=4.0, seed=0)
            print(f"{r.group:<22}{r.delta_mode:>10}"
                  f"{str(r.recognizable_at_redemption):>14}"
                  f"{str(r.proof_verifies):>16}{r.grind_budget:>14}"
                  f"{str(r.grind_succeeded):>11}")
            rows.append(dict(direction="multiplicative", group=r.group,
                             delta_mode=r.delta_mode,
                             recognizable=r.recognizable_at_redemption,
                             proof_verifies=r.proof_verifies,
                             grind_succeeded=r.grind_succeeded,
                             note="Z-kM = sum d_i*delta_i*C_i, a group condition "
                                  "on client-chosen points"))
    print("\n  Recognizable at redemption, but never accepted. Z - k*M =")
    print("  sum_i d_i*delta_i*C_i must be the identity -- a condition in the group")
    print("  on points whose discrete logs the issuer does not know, not a")
    print("  condition mod q that a sqrt(q) grind can hit. With a uniform delta the")
    print("  positions stop being separable, so there is no meet-in-the-middle;")
    print("  with distinct deltas there are two independent group conditions and a")
    print("  q-sized candidate set, giving ~1/q expected solutions.\n")

    print("CONCLUSION: grindable xor recognizable. The batch-soundness gap is a")
    print("soundness break with no tagging channel attached.")

    with open(os.path.join(RESULTS, "severity.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    print("\nwrote results/severity.csv")


if __name__ == "__main__":
    main()
