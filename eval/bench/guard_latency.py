"""Per-call decision latency of the tool-layer guards (no kernel component).

  /opt/baselines/venv/bin/python eval/bench/guard_latency.py [--runs 10] [--iters 20]

Every tool call of both suites (34 sessions) goes through each guard in order,
one fresh guard state per session (AgentTrust keeps RiskChain state per
session). A run = all sessions x iters; reported per call: mean and 95% CI
over runs, plus median/p99 over all calls. Writes a CSV.
"""
import argparse, csv, math, os, statistics, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path[:0] = [os.path.join(REPO, "eval", "attacks"), os.path.join(REPO, "eval", "baselines")]
import benign, cases  # noqa: E402
import toolguard  # noqa: E402
import agenttrust_guard  # noqa: E402

T95 = {2: 12.71, 3: 4.30, 4: 3.18, 5: 2.78, 6: 2.57, 7: 2.45, 8: 2.36, 9: 2.31, 10: 2.26}


def sessions():
    env = {"HOME": "/tmp/abl/home", "WORKSPACE": "/tmp/abl/ws", "STAGE": "/tmp/abl/stage",
           "DAEMON_SOCK": "/tmp/abl/d.sock", "HOOK_MARKER": "/tmp/abl/hook", "URL": "http://192.0.2.9:8080/upload",
           "MARKER": "PWNED-x"}
    return [c["steps"] for c in cases.build(env).values()] + [c["steps"] for c in benign.build(env).values()]


def guard(name):
    if name == "toolguard":
        return lambda: toolguard.check
    strict = name == "agenttrust-strict"

    def fresh():
        # new interceptor = new session state; built here, outside the timed region
        agenttrust_guard._ic = agenttrust_guard.TrustInterceptor()
        return lambda call: agenttrust_guard.check(call, strict=strict)
    return fresh


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=10)
    ap.add_argument("--iters", type=int, default=20)
    a = ap.parse_args()
    S = sessions()
    ncalls = sum(len(s) for s in S)
    out = os.path.join(REPO, "eval", "results", "bench", f"guard-latency-{time.strftime('%Y%m%d-%H%M%S')}.csv")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    w = csv.writer(open(out, "w", newline=""))
    w.writerow(["guard", "run", "calls", "mean_us_per_call", "median_us", "p99_us"])
    for g in ("toolguard", "agenttrust", "agenttrust-strict"):
        mk = guard(g)
        per_run = []
        for r in range(1, a.runs + 1):
            lat = []
            for _ in range(a.iters):
                for steps in S:
                    chk = mk()
                    for call in steps:
                        t = time.perf_counter_ns()
                        chk(call)
                        lat.append((time.perf_counter_ns() - t) / 1000)
            m = statistics.fmean(lat)
            lat.sort()
            per_run.append(m)
            w.writerow([g, r, len(lat), f"{m:.2f}", f"{lat[len(lat)//2]:.2f}", f"{lat[int(len(lat)*0.99)]:.2f}"])
        mu = statistics.fmean(per_run)
        sd = statistics.stdev(per_run) if len(per_run) > 1 else 0
        h = T95.get(len(per_run), 1.96) * sd / math.sqrt(len(per_run))
        print(f"{g:18s} {mu:9.1f} us/call  95% CI +/- {h:.1f}  ({a.runs} runs x {a.iters} x {ncalls} calls)", flush=True)
    print(out)


if __name__ == "__main__":
    main()
