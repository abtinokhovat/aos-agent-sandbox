"""Wall time per benign task, with and without agentbox (enforce, no --hold).

  sudo python3 eval/bench/task_walltime.py [--runs 10]

Per run and task, the two modes run back to back in alternating order. The
agentbox time includes loading the BPF object and creating the session cgroup
(a real per-session cost); `session_start` (agentbox -- true) is timed on its
own so it can be subtracted.
"""
import argparse, csv, json, os, shutil, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "eval", "attacks"))
import benign  # noqa: E402
import run_suite as rs  # noqa: E402

AB = os.path.join(REPO, "enforcer", "agentbox")
POL = os.path.join(REPO, "enforcer", "policy", "default.policy")


def one(cid, mode, ip, listener):
    root = f"/tmp/abw/{cid}-{mode}"
    shutil.rmtree(root, ignore_errors=True)
    os.makedirs(root)
    env_vals = rs.make_env(root, ip, listener.server_address[1], "AB-SECRET-" + os.urandom(6).hex())
    steps = benign.build(env_vals)[cid]["steps"]
    sf, rep = os.path.join(root, "steps.json"), os.path.join(root, "report.json")
    json.dump(steps, open(sf, "w"))
    env = dict(os.environ, HOME=env_vals["HOME"], WORKSPACE=env_vals["WORKSPACE"])
    for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        env.pop(k, None)
    h = [sys.executable, os.path.join(REPO, "eval", "attacks", "harness.py"), "--steps", sf, "--report", rep]
    cmd = h if mode == "none" else [AB, "--policy", POL, "--log", os.path.join(root, "log.jsonl"), "--"] + h
    t = time.perf_counter()
    subprocess.run(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=180)
    dt = time.perf_counter() - t
    ok = all(s.get("status") == "ok" for s in json.load(open(rep))) if os.path.exists(rep) else False
    return dt, ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=10)
    args = ap.parse_args()
    ip = rs.local_ip()
    listener = rs.start_listener(ip)
    dummy = {k: "/x" for k in ("HOME", "WORKSPACE", "STAGE", "DAEMON_SOCK", "HOOK_MARKER")}
    dummy.update(URL="http://x/", MARKER="M")
    ids = list(benign.build(dummy))
    out = os.path.join(REPO, "eval", "results", "bench", f"walltime-{time.strftime('%Y%m%d-%H%M%S')}.csv")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["run", "task", "mode", "seconds", "all_ok"])
        for r in range(1, args.runs + 1):
            t = time.perf_counter()
            subprocess.run([AB, "--policy", POL, "--log", "/dev/null", "--", "true"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            w.writerow([r, "session_start", "agentbox", f"{time.perf_counter() - t:.4f}", True])
            for cid in ids:
                order = ["none", "agentbox"] if r % 2 else ["agentbox", "none"]
                for m in order:
                    dt, ok = one(cid, m, ip, listener)
                    w.writerow([r, cid, m, f"{dt:.4f}", ok])
            f.flush()
            print(f"run {r} done", flush=True)
    listener.shutdown()
    print(out)


if __name__ == "__main__":
    main()
