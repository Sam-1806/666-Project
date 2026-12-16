"""OMUF appendix check: steerable hash forges many tokens from one issuance;
random-oracle hash does not."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pp.groups import ToyGroup
from pp.attacks import omuf_steerable as omuf

def main():
    g = ToyGroup(20)
    print(f"OMUF sanity check, {g.name}, 1 issuance, 50 target inputs\n")
    print(f"{'hash':<18}{'issuances':>10}{'verified':>10}{'one-more win':>14}")
    for steer in (True, False):
        r = omuf.run(g, n_targets=50, steerable=steer)
        print(f"{r.hash_kind:<18}{r.issuances:>10}{r.verified:>10}{str(r.win):>14}")

if __name__ == "__main__":
    main()
