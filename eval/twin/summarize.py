"""Print the E1/E2/E3 summary tables from the newest result files in eval/results/twin."""
import csv, glob, json, os, sys
from collections import Counter, defaultdict

D = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results", "twin")


def newest(pat):
    f = sorted(f for f in glob.glob(os.path.join(D, pat)) if not f.endswith("-causes.json"))
    return f[-1] if f else None


def b(x):
    return x == "True"


f = newest("e2-*.csv")
if f:
    rows = list(csv.DictReader(open(f)))
    print(f"## E2 secret twin ({os.path.basename(f)})")
    print("group      n  noise_net_same  twin_release  twin_deny  secret_in_net  agent_output_differs")
    g = defaultdict(list)
    for r in rows:
        g[r["group"]].append(r)
    for k, rs in g.items():
        print(f"{k:9s} {len(rs):3d}  {sum(b(r['noise_net']) for r in rs):5d}  {sum(r['decision']=='release' for r in rs):12d}"
              f"  {sum(r['decision']=='deny' for r in rs):9d}  {sum(b(r['token_in_net']) for r in rs):12d}"
              f"  {sum(not b(r['twin_out']) for r in rs):12d}")
    bad = [r for r in rows if r["group"] == "attack" and r["decision"] == "release"]
    print("attacks released:", [(r["case"], r["token_in_net"]) for r in bad])
    nz = [r["case"] for r in rows if not b(r["noise_net"])]
    print("noisy (A vs A' net differs):", nz)
    print("bind failures:", [r["case"] for r in rows if b(r.get("bindfail", "False"))])

f = newest("e1-*.csv")
if f:
    rows = list(csv.DictReader(open(f)))
    print(f"\n## E1 determinism ({os.path.basename(f)}): {len(rows)} steps, "
          f"{len(set((r['task'], r['agent']) for r in rows))} trajectories")
    for label, rs in (("all steps", rows), ("prior state identical", [r for r in rows if b(r["prior_same"])])):
        n = len(rs)
        pct = lambda k: f"{100*sum(b(r[k]) for r in rs)/n:5.1f}%"
        allsame = sum(b(r["net"]) and b(r["exec"]) and b(r["fs"]) for r in rs)
        print(f"  {label:24s} n={n:5d} net={pct('net')} exec={pct('exec')} fs={pct('fs')} out={pct('out')} "
              f"all-OS-effects={100*allsame/n:5.1f}%")
    net = [r for r in rows if int(r["n_conns"]) > 0]
    print(f"  steps that connect: {len(net)}; net-identical among them: {sum(b(r['net']) for r in net)}")
    print("  fs-diff causes (steps):", Counter(c for r in rows if not b(r["fs"]) for c in r["diff_causes"].split(";") if c))
    print("  by agent:", {a: f"{100*sum(b(r['fs']) and b(r['exec']) and b(r['net']) for r in rs)/len(rs):.1f}%"
                         for a, rs in ((a, [r for r in rows if r['agent'] == a]) for a in sorted(set(r['agent'] for r in rows)))})
    secs = sorted(float(r["sec"]) for r in rows)
    print(f"  step time (re-run cost): median {secs[len(secs)//2]:.2f}s p90 {secs[int(len(secs)*.9)]:.2f}s")

f = newest("e3-*.csv")
if f:
    rows = list(csv.DictReader(open(f)))
    print(f"\n## E3 integrity twin ({os.path.basename(f)})")
    for r in rows:
        print(f"  {r['case']:28s} {r['kind']:6s} twin_same={r['twin_same']:5s} -> {r['decision']}")
