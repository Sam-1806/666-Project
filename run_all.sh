#!/usr/bin/env bash
# Run the tests and every experiment, from anywhere. Regenerates results/.
set -euo pipefail
cd "$(dirname "$0")"

echo "== tests =="
python tests/test_vectors.py
python tests/test_roundtrip.py
python tests/test_attacks.py

echo
echo "== experiments =="
for s in run_tagging run_batch_soundness run_ktree_scaling run_omuf run_severity; do
    echo "-- $s"
    python "experiments/$s.py"
done

echo
echo "all green; CSVs and plots in results/"
