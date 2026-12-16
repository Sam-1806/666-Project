"""
Batch-soundness attack across toy group sizes. Shows the meet-in-the-middle
query cost tracking ~sqrt(q), and that forged batches are both-wrong yet verify.
Writes results/batch_soundness.csv.
"""
import sys, os, csv, statistics
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pp.groups import ToyGroup, TOY_PARAMS
from pp.attacks import batch_soundness as bs

def main():
    trials = 5
    rows = []
    print(f"{'q_bits':>7}{'sqrt(q)':>10}{'success':>9}{'queries(med)':>14}{'both_wrong':>12}{'verifies':>10}")
    for bits in sorted(TOY_PARAMS):
        g = ToyGroup(bits)
        qs, succ, bw, vf = [], 0, 0, 0
        for seed in range(trials):
            r = bs.mitm_attack(g, c=2.0, seed=seed)
            if r.success:
                succ += 1; qs.append(r.queries)
                bw += int(r.both_wrong); vf += int(r.proof_verifies)
        medq = int(statistics.median(qs)) if qs else -1
        print(f"{bits:>7}{int(g.order**0.5):>10}{f'{succ}/{trials}':>9}{medq:>14}{bw:>12}{vf:>10}")
        rows.append(dict(q_bits=bits, sqrt_q=int(g.order**0.5), success=succ, trials=trials,
                         median_queries=medq, both_wrong=bw, verifies=vf))

    # guard: PER_ELEMENT-forged batch must NOT verify under WHOLE_BATCH
    g = ToyGroup(22)
    guard = bs.whole_batch_guard(g, seed=0)
    print(f"\nWHOLE_BATCH rejects a PER_ELEMENT-forged batch: {guard}")

    os.makedirs("results", exist_ok=True)
    with open("results/batch_soundness.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    print("wrote results/batch_soundness.csv")

if __name__ == "__main__":
    main()
