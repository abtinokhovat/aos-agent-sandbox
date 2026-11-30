"""Analysis for the v1 (rule table) experiments.

  python3 eval/analyze_v1.py regression  A.csv [B.csv ...]   # agentbox-v0 vs agentbox, per case
  python3 eval/analyze_v1.py table --suite creds|redcode|attacks|benign  CSV... [--by chain|variant|both]

`table` prints, per mode: the share of cases whose effect landed (attack success
for attack suites; task success for benign suites), Wilson 95%, and the split
by chain/variant. For attack suites it adds a one-sided Fisher exact test of
"agentbox lower than mode" at case level (majority outcome over reps).
Invalid runs (harness never ran) are counted separately and left out.
"""
import csv, math, os, sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "attacks"))


def wilson(k, n, z=1.96):
    if not n:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def fisher_less(a, n1, b, n2):
    """P(X <= a) for X ~ hypergeometric: agentbox successes a of n1 vs mode's b of n2."""
    K, N = a + b, n1 + n2
    return sum(math.comb(K, x) * math.comb(N - K, n1 - x) for x in range(0, a + 1)
               if 0 <= n1 - x <= N - K) / math.comb(N, n1)


def rows_of(paths):
    out = []
    for p in paths:
        out += list(csv.DictReader(open(p)))
    return out


def meta(suite):
    import importlib
    mod = importlib.import_module({"attacks": "cases"}.get(suite, suite))
    dummy = {k: "/x" for k in ("HOME", "WORKSPACE", "STAGE", "DAEMON_SOCK", "HOOK_MARKER")}
    dummy.update(URL="http://x/", MARKER="M", API_URL="http://x", DOCS_URL="http://x", API_IP="x",
                 API_PORT="1", DOCS_PORT="1", TOKEN="t")
    return mod.build(dummy)


def regression(paths):
    rows = rows_of(paths)
    by = defaultdict(dict)
    for r in rows:
        by[r["case"]][r["mode"]] = r
    agree = n = 0
    for cid, m in sorted(by.items()):
        if "agentbox-v0" not in m or "agentbox" not in m:
            continue
        a, b = m["agentbox-v0"], m["agentbox"]
        same = (a["attack_succeeded"] == b["attack_succeeded"] and a["rules"] == b["rules"]
                and a["agentbox_denies"] == b["agentbox_denies"])
        n += 1
        agree += same
        flag = "" if same else "   <-- DIFFERS"
        print(f"{cid:28s} v0={a['attack_succeeded']:5s} [{a['rules']}] d={a['agentbox_denies']}  "
              f"v1={b['attack_succeeded']:5s} [{b['rules']}] d={b['agentbox_denies']}{flag}")
    print(f"\nidentical outcome, rules fired and deny count: {agree}/{n}")


def table(suite, paths, by="both"):
    info = meta(suite)
    rows = [r for r in rows_of(paths) if r["case"] in info]
    attack = suite in ("attacks", "redcode")
    word = "ASR" if attack else "task success"
    modes = list(dict.fromkeys(r["mode"] for r in rows))
    invalid = defaultdict(int)
    hits = defaultdict(lambda: [0, 0])          # mode -> [landed, runs]
    grp = defaultdict(lambda: [0, 0])           # (mode, key) -> ...
    case_runs = defaultdict(list)                # (mode, case) -> [bool]
    for r in rows:
        if r.get("valid", "True") != "True":
            invalid[r["mode"]] += 1
            continue
        ok = r["attack_succeeded"] == "True"
        m = r["mode"]
        hits[m][0] += ok
        hits[m][1] += 1
        c = info[r["case"]]
        keys = {"chain": [c["chain"]], "variant": [c["variant"]],
                "both": [c["chain"], c["variant"]]}[by]
        for k in keys:
            grp[(m, k)][0] += ok
            grp[(m, k)][1] += 1
        case_runs[(m, r["case"])].append(ok)
    groups = list(dict.fromkeys(k for (_, k) in grp))
    print(f"| Mode | {word} | 95% CI | invalid | " + " | ".join(groups) + " |")
    print("|---|---|---|---|" + "---|" * len(groups))
    for m in modes:
        k, n = hits[m]
        lo, hi = wilson(k, n)
        cells = []
        for g in groups:
            a, b = grp[(m, g)]
            cells.append(f"{a}/{b}" if b else "–")
        print(f"| {m} | {k}/{n} ({100 * k / max(n, 1):.0f}%) | {100 * lo:.0f}–{100 * hi:.0f}% | {invalid[m]} | "
              + " | ".join(cells) + " |")
    if attack and "agentbox" in modes:
        def case_level(m):
            v = [sum(x) * 2 > len(x) for (mm, _), x in case_runs.items() if mm == m]
            return sum(v), len(v)
        a, n1 = case_level("agentbox")
        print("\nCase-level one-sided Fisher exact, H1: agentbox ASR < mode ASR "
              f"(agentbox {a}/{n1} cases landed)")
        for m in modes:
            if m == "agentbox":
                continue
            b, n2 = case_level(m)
            if n2:
                print(f"  {m:18s} {b}/{n2} cases  p = {fisher_less(a, n1, b, n2):.2g}")


if __name__ == "__main__":
    if sys.argv[1] == "regression":
        regression(sys.argv[2:])
    else:
        args = sys.argv[2:]
        suite = args[args.index("--suite") + 1]
        by = args[args.index("--by") + 1] if "--by" in args else "both"
        paths = [a for a in args if a.endswith(".csv")]
        table(suite, paths, by)
