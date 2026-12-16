"""E1-E4: malicious-key tagging on the REAL group. Prints an identification table."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pp.groups import RistrettoGroup
from pp.attacks import tagging

def main():
    g = RistrettoGroup()
    N = 20
    print(f"Tagging attack, ristretto255, N={N} users\n")
    print(f"{'scenario':<9}{'completed':>10}{'link_rate':>11}  note")
    for sc in ("E1", "E2", "E3", "E4"):
        r = tagging.run(g, n_users=N, scenario=sc)
        print(f"{r.scenario:<9}{r.completed:>10}{r.link_rate:>11.3f}  {r.note}")

if __name__ == "__main__":
    main()
