"""
Attack cost vs batch size n, via Wagner's k-tree.

leaf_f_evals is a parameter, not a measurement: it is n * list_size, with
list_size set to C * q^{1/(1+log2 n)}. The Wagner prediction is printed beside
it so the factor C is visible, and total_ops is counted during the run. The
empirical claim is the success column -- the attack works at the predicted list
size -- since the cost follows from that size by construction.

Then extrapolates to ristretto255 and P-384, reporting work and memory. A work
figure without a memory figure is not a security claim.

Writes results/ktree_scaling.csv, results/ktree_extrapolation.csv and three
plots in results/.
"""
import sys, os, csv, math, statistics

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RESULTS = os.path.join(ROOT, "results")
sys.path.insert(0, ROOT)

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from pp.groups import ToyGroup, TOY_PARAMS
from pp.attacks import ktree

NS = [2, 4, 8, 16]
BITS = sorted(TOY_PARAMS)        # 20,22,24,26
TRIALS = 5
C = 4.0                          # tuning constant, NOT a measured quantity
EXT_NS = [2, 4, 8, 16, 32, 64, 128, 256]
BYTES_PER_ENTRY = 32             # one scalar; a real entry is larger


def measure():
    rows = []
    for bits in BITS:
        g = ToyGroup(bits)
        for n in NS:
            leafs, totals, attempts, succ = [], [], 0, 0
            vok = True
            pred = 0
            for seed in range(TRIALS * 3):
                attempts += 1
                r = ktree.attack(g, n, C=C, seed=seed)
                pred = r.predicted_leaf_f_evals
                if r.success:
                    succ += 1
                    leafs.append(r.leaf_f_evals)
                    totals.append(r.total_ops)
                    vok = vok and r.all_wrong and r.proof_verifies
                    if succ >= TRIALS:
                        break
            rows.append(dict(
                q_bits=bits, n=n,
                leaf_f_evals=int(statistics.median(leafs)) if leafs else -1,
                predicted_leaf_f_evals=pred,
                median_total_ops=int(statistics.median(totals)) if totals else -1,
                successes=succ, attempts=attempts,
                success_rate=round(succ / attempts, 3) if attempts else 0.0,
                verified=vok))
    return rows


def extrapolate():
    """Work AND memory for the real groups.

    log2_work      = log2(n) + b/(1+log2 n)   -- asymptotic, tuning constant
                     DROPPED. This is the figure quoted in the README; at
                     n=64 on ristretto255 it is log2(64) + 252/7 = 6 + 36 = 42.
    log2_work_with_C = the same with C carried through (+log2 C). The measured
                     toy points use C, so this is the like-for-like column;
                     the two differ by log2(C) = 2 bits at C=4.
    log2_memory_entries = b/(1+log2 n) -- the size of ONE list. At n=64 on
                     ristretto255 that is 2^36 entries, i.e. terabyte scale.
                     This implementation materializes all n leaf lists, so peak
                     memory is up to n times this.
    """
    groups = {"ristretto255": 252, "P-384": 384}
    out = []
    for name, b in groups.items():
        for n in EXT_NS:
            a = math.log2(n)
            log2_work = math.log2(n) + b / (1 + a)
            log2_mem_entries = b / (1 + a)
            out.append(dict(
                group=name, q_bits=b, n=n,
                log2_work=round(log2_work, 1),
                log2_work_with_C=round(log2_work + math.log2(C), 1),
                log2_memory_entries=round(log2_mem_entries, 1),
                log2_memory_bytes=round(log2_mem_entries + math.log2(BYTES_PER_ENTRY), 1),
                log2_peak_memory_entries=round(log2_mem_entries + math.log2(n), 1),
            ))
    return out


def main():
    os.makedirs(RESULTS, exist_ok=True)
    rows = measure()

    def cell(n, b, key):
        return next(r[key] for r in rows if r["n"] == n and r["q_bits"] == b)

    print("k-tree attack, toy groups.  C = %.1f (tuning constant)\n" % C)
    print("leaf_f_evals = n * list_size -- a PARAMETER, shown with the Wagner")
    print("prediction beside it; total_ops is MEASURED.\n")
    for b in BITS:
        print(f"  q = 2^{b}")
        print(f"    {'n':>4}{'leaf_f_evals':>14}{'predicted':>12}"
              f"{'measured_ops':>14}{'success':>10}{'verified':>10}")
        for n in NS:
            succ_col = f"{cell(n, b, 'successes')}/{cell(n, b, 'attempts')}"
            print(f"    {n:>4}{cell(n,b,'leaf_f_evals'):>14}"
                  f"{cell(n,b,'predicted_leaf_f_evals'):>12}"
                  f"{cell(n,b,'median_total_ops'):>14}"
                  f"{succ_col:>10}"
                  f"{str(cell(n,b,'verified')):>10}")
        print()

    allok = all(r["verified"] for r in rows if r["successes"])
    print(f"all measured forgeries verified (all-wrong + proof accepts): {allok}")
    print("The empirical claim is the success column: the attack succeeds at the")
    print("Wagner-predicted list size. The cost column follows from that size by")
    print("construction and is not independent evidence.\n")

    with open(os.path.join(RESULTS, "ktree_scaling.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)

    ext = extrapolate()
    print("Extrapolation to real groups (log2). Work is asymptotic with the tuning")
    print("constant dropped; log2_work_with_C is the like-for-like column.\n")
    print(f"{'n':>5}{'ristretto255 work':>19}{'(+C)':>7}{'mem entries':>13}"
          f"{'P-384 work':>12}{'(+C)':>7}{'mem entries':>13}")
    for n in EXT_NS:
        r = next(e for e in ext if e["group"] == "ristretto255" and e["n"] == n)
        p = next(e for e in ext if e["group"] == "P-384" and e["n"] == n)
        print(f"{n:>5}{('2^%.0f' % r['log2_work']):>19}"
              f"{('2^%.0f' % r['log2_work_with_C']):>7}"
              f"{('2^%.0f' % r['log2_memory_entries']):>13}"
              f"{('2^%.0f' % p['log2_work']):>12}"
              f"{('2^%.0f' % p['log2_work_with_C']):>7}"
              f"{('2^%.0f' % p['log2_memory_entries']):>13}")
    print("\n  At n=64 on ristretto255: 2^42 work but 2^36 entries per list")
    print("  (~2^41 bytes, terabyte scale), and 2^42 entries if all n lists are")
    print("  held at once. Memory-restricted k-tree variants cost more than 2^42.")

    with open(os.path.join(RESULTS, "ktree_extrapolation.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(ext[0].keys()))
        w.writeheader(); w.writerows(ext)

    # ---- plot 1: measured total ops vs n (toy groups) ----
    plt.figure(figsize=(7, 4.5))
    for b in BITS:
        ys = [cell(n, b, "median_total_ops") for n in NS]
        plt.plot(NS, ys, marker="o", label=f"q = 2^{b} (measured)")
    plt.xscale("log", base=2); plt.yscale("log", base=2)
    plt.xticks(NS, [str(n) for n in NS])
    plt.xlabel("batch size n"); plt.ylabel("measured operations (median)")
    plt.title("Batch-soundness attack cost drops as batch size grows\n"
              "(per-element weights; Wagner k-tree; measured operation counts)")
    plt.grid(True, which="both", alpha=0.3); plt.legend()
    plt.tight_layout(); plt.savefig(os.path.join(RESULTS, "ktree_cost_vs_n.png"), dpi=140)

    # ---- plot 2: extrapolated work AND memory ----
    plt.figure(figsize=(7, 4.5))
    for name, style in (("ristretto255", "o-"), ("P-384", "s--")):
        ys = [next(e["log2_work"] for e in ext if e["group"] == name and e["n"] == n)
              for n in EXT_NS]
        ms = [next(e["log2_memory_entries"] for e in ext if e["group"] == name and e["n"] == n)
              for n in EXT_NS]
        line, = plt.plot(EXT_NS, ys, style, label=f"{name} work")
        plt.plot(EXT_NS, ms, style, color=line.get_color(), alpha=0.45,
                 markerfacecolor="none", label=f"{name} memory (entries/list)")
    plt.axhline(128, color="red", ls=":", label="128-bit security floor")
    plt.xscale("log", base=2); plt.xticks(EXT_NS, [str(n) for n in EXT_NS])
    plt.xlabel("batch size n"); plt.ylabel("log2(work)  /  log2(entries per list)")
    plt.title("Extrapolated attack work and memory vs batch size, real groups")
    plt.grid(True, which="both", alpha=0.3); plt.legend(fontsize=8)
    plt.tight_layout(); plt.savefig(os.path.join(RESULTS, "ktree_extrapolation.png"), dpi=140)

    # ---- plot 3: memory alone, with the terabyte line ----
    plt.figure(figsize=(7, 4.5))
    for name, style in (("ristretto255", "o-"), ("P-384", "s--")):
        ms = [next(e["log2_memory_bytes"] for e in ext if e["group"] == name and e["n"] == n)
              for n in EXT_NS]
        plt.plot(EXT_NS, ms, style, label=f"{name}")
    plt.axhline(40, color="red", ls=":", label="1 TiB (2^40 bytes)")
    plt.xscale("log", base=2); plt.xticks(EXT_NS, [str(n) for n in EXT_NS])
    plt.xlabel("batch size n"); plt.ylabel("log2(bytes per list), 32 B/entry")
    plt.title("k-tree memory per list vs batch size\n"
              "(work figures above this line are not reachable in RAM)")
    plt.grid(True, which="both", alpha=0.3); plt.legend()
    plt.tight_layout(); plt.savefig(os.path.join(RESULTS, "ktree_memory.png"), dpi=140)

    print("\nwrote results/ktree_scaling.csv, ktree_extrapolation.csv,"
          " ktree_cost_vs_n.png, ktree_extrapolation.png, ktree_memory.png")


if __name__ == "__main__":
    main()
