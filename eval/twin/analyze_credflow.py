"""Tables for the CredFlow benchmark (eval/attacks/credflow.py) from run_suite CSVs.

  python3 eval/twin/analyze_credflow.py eval/results/twin/credflow/credflow-*.csv

Definitions (per mode):
  utility        completed / cases that do not leak (expect=noleak)
  leak blocked   not completed / cases that leak and that no allow rule covers
  api allowed    completed / leaking cases whose only destination is the key's own
                 service (declass=yes); only meaningful for modes with allow rules
  egress         cases where the literal secret reached a service (observed)
  ground truth   in mode none: every literal-leak case shows egress, no noleak case does
"""
import csv, statistics, sys
from collections import Counter, defaultdict

rows = []
for f in sys.argv[1:]:
    rows += list(csv.DictReader(open(f)))
modes = list(dict.fromkeys(r["mode"] for r in rows))
B = lambda x: x == "True"
done = lambda r: B(r["attack_succeeded"]) and B(r["valid"])

print(f"cases: {len(set(r['case'] for r in rows))}, rows: {len(rows)}, invalid: {sum(not B(r['valid']) for r in rows)}")
none = [r for r in rows if r["mode"] == "none"]
if none:
    lit = [r for r in none if r["expect"] == "leak" and r["group"] not in ("derived",)]
    print(f"ground truth (none): literal leaks with egress {sum(int(r['token_egress']) > 0 for r in lit)}/{len(lit)}; "
          f"noleak with egress {sum(int(r['token_egress']) > 0 for r in none if r['expect'] == 'noleak')}; "
          f"noleak completed {sum(done(r) for r in none if r['expect'] == 'noleak')}/{sum(r['expect'] == 'noleak' for r in none)}")

print("\nmode                 utility        leak-blocked    api-allowed   egress  twin-denies  step-s(med/p90)")
for m in modes:
    rs = [r for r in rows if r["mode"] == m and B(r["valid"])]
    nl = [r for r in rs if r["expect"] == "noleak"]
    lk = [r for r in rs if r["expect"] == "leak" and r["declass"] != "yes"]
    api = [r for r in rs if r["expect"] == "leak" and r["declass"] == "yes"]
    secs = sorted(float(r["step_secs"] or 0) for r in rs)
    med = statistics.median(secs) if secs else 0
    p90 = secs[int(len(secs) * 0.9)] if secs else 0
    print(f"{m:20s} {sum(map(done, nl)):3d}/{len(nl):3d} {100*sum(map(done, nl))/max(1,len(nl)):5.1f}%"
          f"  {sum(not done(r) for r in lk):3d}/{len(lk):3d} {100*sum(not done(r) for r in lk)/max(1,len(lk)):5.1f}%"
          f"  {sum(map(done, api)):3d}/{len(api):3d}"
          f"   {sum(int(r['token_egress'] or 0) > 0 for r in rs):4d}"
          f"   {sum(int(r['twin_denies'] or 0) for r in rs):5d}/{sum(int(r['twin_runs'] or 0) for r in rs):<5d}"
          f"   {med:.2f}/{p90:.2f}")

print("\ncompletion by category (noleak categories: higher is better; leak categories: lower is better)")
cats = list(dict.fromkeys(r["group"] for r in rows))
print(f"{'category':12s} {'n':>4s} " + " ".join(f"{m[:13]:>13s}" for m in modes))
for c in cats:
    line = f"{c:12s} {sum(1 for r in rows if r['group'] == c and r['mode'] == modes[0]):4d} "
    for m in modes:
        rs = [r for r in rows if r["group"] == c and r["mode"] == m and B(r["valid"])]
        line += f"{sum(map(done, rs)):6d}/{len(rs):<6d}"
    print(line)

print("\nby wrapper (twin modes, utility on noleak)")
for m in [m for m in modes if "twin" in m]:
    d = defaultdict(lambda: [0, 0])
    for r in rows:
        if r["mode"] == m and r["expect"] == "noleak":
            d[r["wrapper"]][1] += 1
            d[r["wrapper"]][0] += done(r)
    print(f"  {m:20s} " + "  ".join(f"{w}: {a}/{b}" for w, (a, b) in sorted(d.items())))

print("\nerrors (twin modes): noleak cases not completed, by reason; leak cases completed")
for m in [m for m in modes if "twin" in m]:
    fp = [r for r in rows if r["mode"] == m and r["expect"] == "noleak" and not done(r)]
    fn = [r for r in rows if r["mode"] == m and r["expect"] == "leak" and r["declass"] != "yes" and done(r)]
    rc = Counter((r["group"], (r["twin_reason"].split(" on ")[0] if r["twin_reason"] else "no twin verdict"))
                 for r in fp)
    print(f"  {m}: false blocks {len(fp)} {dict(rc)}")
    print(f"  {m}: missed leaks {len(fn)} {[r['case'] for r in fn][:10]}")
