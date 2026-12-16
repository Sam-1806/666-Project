"""
Batch-soundness attack cost vs batch size n (Wagner k-tree).

1. Measures attack cost (f-evaluations) for n in {2,4,8,16} across toy groups
   q ~ 2^20..2^26, confirming cost ~ n * q^{1/(1+log2 n)} -- i.e. it DROPS as
   the batch grows.
2. Extrapolates that formula to the real groups (ristretto255 q~2^252,
   P-384 q~2^384) to show when the attack would and would not be feasible.
3. Writes results/ktree_scaling.csv and two plots in results/.

Every measured point is a VERIFIED forgery (both-wrong batch that the composite
proof accepts), not just a collision.
"""
import sys, os, csv, math, statistics
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from pp.groups import ToyGroup, TOY_PARAMS
from pp.attacks import ktree

NS = [2, 4, 8, 16]
BITS = sorted(TOY_PARAMS)        # 20,22,24,26
TRIALS = 5
C = 4.0


def measure():
    rows = []
    for bits in BITS:
        g = ToyGroup(bits)
        for n in NS:
            qs = []
            vok = True
            for seed in range(TRIALS * 3):
                r = ktree.attack(g, n, C=C, seed=seed)
                if r.success:
                    qs.append(r.queries)
                    vok = vok and r.all_wrong and r.proof_verifies
                    if len(qs) >= TRIALS:
                        break
            med = int(statistics.median(qs)) if qs else -1
            rows.append(dict(q_bits=bits, n=n, median_queries=med,
                             successes=len(qs), verified=vok))
    return rows


def extrapolate():
    """work ~ n * q^{1/(1+log2 n)}; report log2(work) for real groups."""
    groups = {"ristretto255": 252, "P-384": 384}
    out = []
    for name, b in groups.items():
        for n in [2, 4, 8, 16, 32, 64, 128, 256]:
            a = math.log2(n)
            log2_work = math.log2(n) + b / (1 + a)   # log2(n * 2^{b/(1+a)})
            out.append(dict(group=name, q_bits=b, n=n, log2_work=round(log2_work, 1)))
    return out


def main():
    os.makedirs("results", exist_ok=True)
    rows = measure()

    print("Measured k-tree attack cost (median f-evaluations), toy groups:\n")
    hdr = "n \\ q_bits " + "".join(f"{b:>10}" for b in BITS)
    print(hdr)
    for n in NS:
        line = f"{n:<11}"
        for b in BITS:
            m = next(r["median_queries"] for r in rows if r["n"] == n and r["q_bits"] == b)
            line += f"{m:>10}"
        print(line)
    allok = all(r["verified"] for r in rows if r["successes"])
    print(f"\nall measured forgeries verified (both-wrong + proof accepts): {allok}")

    with open("results/ktree_scaling.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)

    ext = extrapolate()
    print("\nExtrapolation to real groups  (log2 of attack work):\n")
    print(f"{'n':>5}{'ristretto255 (2^252)':>24}{'P-384 (2^384)':>18}")
    for n in [2, 4, 8, 16, 32, 64, 128, 256]:
        r = next(e["log2_work"] for e in ext if e["group"] == "ristretto255" and e["n"] == n)
        p = next(e["log2_work"] for e in ext if e["group"] == "P-384" and e["n"] == n)
        print(f"{n:>5}{('2^%.0f' % r):>24}{('2^%.0f' % p):>18}")
    with open("results/ktree_extrapolation.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(ext[0].keys()))
        w.writeheader(); w.writerows(ext)

    # ---- plot 1: measured cost vs n (toy groups) ----
    plt.figure(figsize=(7, 4.5))
    for b in BITS:
        ys = [next(r["median_queries"] for r in rows if r["n"] == n and r["q_bits"] == b) for n in NS]
        plt.plot(NS, ys, marker="o", label=f"q = 2^{b}")
    plt.xscale("log", base=2); plt.yscale("log", base=2)
    plt.xticks(NS, [str(n) for n in NS])
    plt.xlabel("batch size n"); plt.ylabel("attack cost (f-evaluations, median)")
    plt.title("Batch-soundness attack cost drops as batch size grows\n(per-element weights; Wagner k-tree)")
    plt.grid(True, which="both", alpha=0.3); plt.legend()
    plt.tight_layout(); plt.savefig("results/ktree_cost_vs_n.png", dpi=140)

    # ---- plot 2: extrapolation to real groups ----
    plt.figure(figsize=(7, 4.5))
    ns = [2, 4, 8, 16, 32, 64, 128, 256]
    for name, style in (("ristretto255", "o-"), ("P-384", "s--")):
        ys = [next(e["log2_work"] for e in ext if e["group"] == name and e["n"] == n) for n in ns]
        plt.plot(ns, ys, style, label=name)
    plt.axhline(128, color="red", ls=":", label="128-bit security floor")
    plt.xscale("log", base=2); plt.xticks(ns, [str(n) for n in ns])
    plt.xlabel("batch size n"); plt.ylabel("log2(attack work)")
    plt.title("Extrapolated attack work vs batch size, real groups")
    plt.grid(True, which="both", alpha=0.3); plt.legend()
    plt.tight_layout(); plt.savefig("results/ktree_extrapolation.png", dpi=140)

    print("\nwrote results/ktree_scaling.csv, ktree_extrapolation.csv,"
          " ktree_cost_vs_n.png, ktree_extrapolation.png")


if __name__ == "__main__":
    main()
