#!/usr/bin/env bash
# Virtual-time sweeps behind results/SUMMARY.md. Deterministic per seed.
#   reg_sweep.jsonl      - 1000 modems, ranging backoff window x 3 seeds
#   fairness_sweep.jsonl - 100 modems (10 backlogged: 5x1500 B, 5x256 B), FCFS vs DRR quantum x 3 seeds
set -euo pipefail
SIM=${SIM:-build/nd_sim}
OUT=${OUT:-results}
mkdir -p "$OUT"

: > "$OUT/reg_sweep.jsonl"
for bo in 0,4 2,6 4,8 6,10 8,12; do
  for s in 1 2 3; do
    "$SIM" --cms 1000 --until-s 300 --rng-bo "$bo" --seed "$s" >> "$OUT/reg_sweep.jsonl" || true
  done
done

: > "$OUT/fairness_sweep.jsonl"
for s in 1 2 3; do
  "$SIM" --cms 100 --rng-bo 4,8 --traffic-s 20 --heavy 10 --heavy-bytes 1500,256 --light-gap-ms 100 \
      --policy fcfs --seed "$s" >> "$OUT/fairness_sweep.jsonl"
  for q in 8 16 32 64; do
    "$SIM" --cms 100 --rng-bo 4,8 --traffic-s 20 --heavy 10 --heavy-bytes 1500,256 --light-gap-ms 100 \
        --policy drr --quantum "$q" --seed "$s" >> "$OUT/fairness_sweep.jsonl"
  done
done
echo "wrote $OUT/reg_sweep.jsonl $OUT/fairness_sweep.jsonl"
