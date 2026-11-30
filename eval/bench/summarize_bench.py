"""Summarize a bench CSV: mean ns/op +/- 95% CI (t, over runs) per condition and op, and
overhead vs the `unloaded` condition of the SAME file (difference of means, Welch CI).

  python3 eval/bench/summarize_bench.py eval/results/bench/bench-guards-<stamp>.csv
"""
import csv, math, statistics, sys
from collections import defaultdict

T = {2: 12.71, 3: 4.30, 4: 3.18, 5: 2.78, 6: 2.57, 7: 2.45, 8: 2.36, 9: 2.31, 10: 2.26, 15: 2.14, 20: 2.09}


def t95(n):
    return T.get(n, 2.0)


rows = list(csv.DictReader(open(sys.argv[1])))
d = defaultdict(list)
for r in rows:
    d[(r["condition"], r["op"])].append(float(r["ns_per_op"]))
conds = list(dict.fromkeys(r["condition"] for r in rows))
ops = list(dict.fromkeys(r["op"] for r in rows))
print("| Op | " + " | ".join(f"{c} ns/op" for c in conds) + " | " +
      " | ".join(f"{c} vs unloaded" for c in conds if c != "unloaded") + " |")
print("|---|" + "---|" * (2 * len(conds) - 1))
for op in ops:
    cells, deltas = [], []
    base = d.get(("unloaded", op), [])
    for c in conds:
        v = d.get((c, op), [])
        if len(v) < 2:
            cells.append("n/a")
            continue
        m, s = statistics.fmean(v), statistics.stdev(v)
        cells.append(f"{m:,.0f} ± {t95(len(v)) * s / math.sqrt(len(v)):,.0f}")
        if c != "unloaded" and len(base) >= 2:
            mb, sb = statistics.fmean(base), statistics.stdev(base)
            se = math.sqrt(s * s / len(v) + sb * sb / len(base))
            diff = m - mb
            deltas.append(f"{100 * diff / mb:+.1f}% ({diff:+,.0f} ± {t95(min(len(v), len(base))) * se:,.0f} ns)")
        elif c != "unloaded":
            deltas.append("n/a")
    print(f"| {op} | " + " | ".join(cells) + " | " + " | ".join(deltas) + " |")
