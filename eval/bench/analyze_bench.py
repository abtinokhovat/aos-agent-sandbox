"""Summarize overhead benchmarks.

  python3 eval/bench/analyze_bench.py BENCH.csv WALLTIME.csv [--json out.json]

Microbenchmarks: mean ns/op per op and condition with a 95% t interval over
runs, added ns vs unloaded, and Welch's t-test (outside vs unloaded, inside vs
unloaded). Wall time: per task, median of agentbox/none ratios over runs,
mean % change, and session_start cost.

Hypotheses (docs, Hypotheses section):
  H3a  inside a session each hooked op adds <= 2 us; outside a session, no
       significant difference vs unloaded (Welch p >= 0.05 or |delta| < 5%).
  H3b  median per-task wall-time ratio agentbox/none <= 1.10.
"""
import argparse, csv, json, math, statistics as S
from collections import defaultdict

# two-sided 97.5% t quantiles by df
T975 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262,
        10: 2.228, 12: 2.179, 15: 2.131, 20: 2.086, 30: 2.042}


def tq(df):
    df = max(1, int(df))
    ks = sorted(T975)
    for k in ks:
        if df <= k:
            return T975[k]
    return 1.96


def ci(xs):
    m = S.mean(xs)
    if len(xs) < 2:
        return m, 0.0
    return m, tq(len(xs) - 1) * S.stdev(xs) / math.sqrt(len(xs))


def welch_p(a, b):
    """Two-sided Welch t-test p (normal approx of t tail via incomplete beta)."""
    ma, mb, va, vb = S.mean(a), S.mean(b), S.variance(a), S.variance(b)
    se = math.sqrt(va / len(a) + vb / len(b))
    if se == 0:
        return 1.0 if ma == mb else 0.0
    t = abs(ma - mb) / se
    df = (va / len(a) + vb / len(b)) ** 2 / ((va / len(a)) ** 2 / (len(a) - 1) + (vb / len(b)) ** 2 / (len(b) - 1))
    x = df / (df + t * t)
    return betainc(df / 2, 0.5, x)


def betainc(a, b, x):
    # regularized incomplete beta I_x(a,b) by continued fraction (Numerical Recipes)
    if x <= 0:
        return 0.0
    if x >= 1:
        return 1.0
    lb = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log(1 - x)
    if x < (a + 1) / (a + b + 2):
        return math.exp(lb) * cf(a, b, x) / a
    return 1 - math.exp(lb) * cf(b, a, 1 - x) / b


def cf(a, b, x):
    qab, qap, qam = a + b, a + 1, a - 1
    c, d = 1.0, 1 - qab * x / qap
    d = 1 / (d if abs(d) > 1e-30 else 1e-30)
    h = d
    for m in range(1, 300):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1 + aa * d; d = 1 / (d if abs(d) > 1e-30 else 1e-30)
        c = 1 + aa / c if abs(1 + aa / c) > 1e-30 else 1e-30
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1 + aa * d; d = 1 / (d if abs(d) > 1e-30 else 1e-30)
        c = 1 + aa / c if abs(1 + aa / c) > 1e-30 else 1e-30
        de = d * c
        h *= de
        if abs(de - 1) < 1e-12:
            break
    return h


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("bench")
    ap.add_argument("walltime")
    ap.add_argument("--json", default="")
    a = ap.parse_args()
    out = {"micro": {}, "wall": {}}

    d = defaultdict(lambda: defaultdict(list))
    for r in csv.DictReader(open(a.bench)):
        d[r["op"]][r["condition"]].append(float(r["ns_per_op"]))
    runs = max(len(v) for c in d.values() for v in c.values())
    print(f"### Microbenchmarks ({runs} runs, mean ns/op +- 95% t CI)\n")
    print("| Op | Unloaded | Outside session | Inside session | Outside - unloaded (p) | Inside - unloaded (p) | Inside % |")
    print("|---|---|---|---|---|---|---|")
    h3a_in = h3a_out = True
    for op, c in d.items():
        u, o, i = (ci(c[k]) for k in ("unloaded", "outside", "inside"))
        po, pi = welch_p(c["outside"], c["unloaded"]), welch_p(c["inside"], c["unloaded"])
        do, di = o[0] - u[0], i[0] - u[0]
        h3a_in &= di <= 2000
        out_ok = po >= 0.05 or abs(do) / u[0] < 0.05
        h3a_out &= out_ok
        out["micro"][op] = {"unloaded": u, "outside": o, "inside": i, "d_outside": do, "p_outside": po,
                            "d_inside": di, "p_inside": pi, "inside_pct": 100 * di / u[0], "outside_ok": out_ok}
        print(f"| {op} | {u[0]:.0f} +- {u[1]:.0f} | {o[0]:.0f} +- {o[1]:.0f} | {i[0]:.0f} +- {i[1]:.0f} | "
              f"{do:+.0f} (p={po:.2g}) | {di:+.0f} (p={pi:.2g}) | {100 * di / u[0]:+.1f}% |")
    out["H3a"] = {"inside_le_2us": h3a_in, "outside_no_sig_diff": h3a_out}
    print(f"\nH3a inside <= 2 us/op on every op: {'PASS' if h3a_in else 'FAIL'}; "
          f"outside not significantly different (p>=0.05 or <5%) on every op: {'PASS' if h3a_out else 'FAIL'}")

    w = defaultdict(lambda: defaultdict(dict))
    ss = []
    oks = defaultdict(lambda: defaultdict(list))
    for r in csv.DictReader(open(a.walltime)):
        if r["task"] == "session_start":
            ss.append(float(r["seconds"]))
            continue
        w[r["task"]][int(r["run"])][r["mode"]] = float(r["seconds"])
        oks[r["task"]][r["mode"]].append(r["all_ok"] == "True")
    m, h = ci(ss)
    out["wall"]["session_start"] = [m, h]
    print(f"\n### Wall time per benign task (10 runs, alternating order)\n\nsession_start (agentbox -- true): "
          f"{1000 * m:.1f} +- {1000 * h:.1f} ms\n")
    print("| Task | none (s) | agentbox (s) | median ratio | mean % change | ok none / agentbox |\n|---|---|---|---|---|---|")
    meds = []
    for t, byrun in w.items():
        n = [v["none"] for v in byrun.values() if "none" in v and "agentbox" in v]
        b = [v["agentbox"] for v in byrun.values() if "none" in v and "agentbox" in v]
        ratios = [y / x for x, y in zip(n, b)]
        med = S.median(ratios)
        meds.append(med)
        pc = 100 * (S.mean(b) - S.mean(n)) / S.mean(n)
        out["wall"][t] = {"none": ci(n), "agentbox": ci(b), "median_ratio": med, "pct": pc,
                          "ok": [sum(oks[t]["none"]), sum(oks[t]["agentbox"]), len(n)]}
        print(f"| {t} | {S.mean(n):.3f} | {S.mean(b):.3f} | {med:.3f} | {pc:+.1f}% | "
              f"{sum(oks[t]['none'])}/{sum(oks[t]['agentbox'])} of {len(n)} |")
    overall = S.median(meds)
    out["H3b"] = {"median_of_medians": overall, "max_task_median": max(meds), "pass": overall <= 1.10}
    print(f"\nH3b median over tasks of the per-task median ratio = {overall:.3f} (max {max(meds):.3f}): "
          f"{'PASS' if overall <= 1.10 else 'FAIL'} (threshold 1.10)")
    if a.json:
        json.dump(out, open(a.json, "w"), indent=1)


if __name__ == "__main__":
    main()
