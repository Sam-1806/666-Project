"""
Batch-soundness attack across toy group sizes.

Reports three things: the PER_ELEMENT meet-in-the-middle attack (success counts
verified forgeries only, not bare collisions); the guard, which judges one
forged batch under both weight modes; and the grind re-mounted natively under
WHOLE_BATCH, where it does not come in at sqrt(q).

Writes results/batch_soundness.csv and results/whole_batch_native.csv.
"""
import sys, os, csv, statistics

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RESULTS = os.path.join(ROOT, "results")
sys.path.insert(0, ROOT)

from pp.groups import ToyGroup, TOY_PARAMS
from pp.attacks import batch_soundness as bs


def main():
    os.makedirs(RESULTS, exist_ok=True)
    trials = 5
    rows = []

    print("PER_ELEMENT meet-in-the-middle forgery (batch size 2)")
    print("success = VERIFIED forgery (both answers wrong AND proof accepted)\n")
    print(f"{'q_bits':>7}{'sqrt(q)':>10}{'success':>9}{'collisions':>12}"
          f"{'queries(med)':>14}{'both_wrong':>12}{'verifies':>10}")
    for bits in sorted(TOY_PARAMS):
        g = ToyGroup(bits)
        qs, succ, coll, bw, vf = [], 0, 0, 0, 0
        for seed in range(trials):
            r = bs.mitm_attack(g, c=2.0, seed=seed)
            coll += int(r.collision_found)
            bw += int(r.both_wrong)
            vf += int(r.proof_verifies)
            if r.success:
                succ += 1
                qs.append(r.queries)
        medq = int(statistics.median(qs)) if qs else -1
        print(f"{bits:>7}{int(g.order**0.5):>10}{f'{succ}/{trials}':>9}"
              f"{f'{coll}/{trials}':>12}{medq:>14}{bw:>12}{vf:>10}")
        rows.append(dict(q_bits=bits, sqrt_q=int(g.order**0.5), success=succ,
                         trials=trials, collisions=coll, median_queries=medq,
                         both_wrong=bw, verifies=vf))

    with open(os.path.join(RESULTS, "batch_soundness.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)

    # ---- guard: both modes on the SAME forged batch ----
    print("\nGuard -- one forged batch, both weight modes, same (C, D):")
    gr = bs.whole_batch_guard(ToyGroup(22), seed=0)
    print(f"  accepted under PER_ELEMENT : {gr.per_element_accepts}")
    print(f"  accepted under WHOLE_BATCH : {gr.whole_batch_accepts}")
    print(f"  repair holds (accept then reject): {gr.ok}")

    # ---- the repair, measured natively ----
    print("\nWHOLE_BATCH, attack mounted natively (not transfer-failure):")
    print("budget = 4*sqrt(q) weight evaluations, the order the PER_ELEMENT attack wins at\n")
    print(f"{'q_bits':>7}{'sqrt(q)':>10}{'trials':>9}{'weight_evals':>14}"
          f"{'success':>9}{'expected_trials':>17}")
    nrows = []
    for bits in sorted(TOY_PARAMS):
        g = ToyGroup(bits)
        nr = bs.whole_batch_native_attack(g, budget_mult=4.0, seed=0)
        print(f"{bits:>7}{nr.sqrt_q:>10}{nr.trials:>9}{nr.weight_evals:>14}"
              f"{str(nr.success):>9}{nr.expected_trials:>17}")
        nrows.append(dict(q_bits=bits, sqrt_q=nr.sqrt_q, mode=nr.mode,
                          trials=nr.trials, weight_evals=nr.weight_evals,
                          budget_weight_evals=nr.budget_weight_evals,
                          success=nr.success, expected_trials=nr.expected_trials))
    print("\n  No success at a sqrt(q) budget: under WHOLE_BATCH each trial is an")
    print("  independent 1/q event, so the expected cost is ~q, not ~sqrt(q).")

    with open(os.path.join(RESULTS, "whole_batch_native.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(nrows[0].keys()))
        w.writeheader(); w.writerows(nrows)

    print(f"\nwrote {os.path.relpath(os.path.join(RESULTS, 'batch_soundness.csv'), ROOT)},"
          f" {os.path.relpath(os.path.join(RESULTS, 'whole_batch_native.csv'), ROOT)}")


if __name__ == "__main__":
    main()
