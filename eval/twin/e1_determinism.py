"""E1: are real agent steps deterministic enough to re-run as a twin?

Replays each SWE-bench trajectory (40 tasks x 3 agents, eval/swebench) twice
from the same pristine state at the same path, each step under strace, and
compares every step's effects between the two runs (eval/twin/effects.py).
A twin re-runs one step from the state before it, so the number that matters
is the agreement on steps whose prior state was identical in both runs
("prior_same"); steps after an earlier divergence are reported separately.

  sudo python3 eval/twin/e1_determinism.py [--agents a,b] [--tasks t1,t2]
"""
import argparse, csv, hashlib, json, os, shutil, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "eval", "swebench"))
import effects as fx  # noqa: E402
import replay_host as rh  # noqa: E402

ROOT = "/tmp/twin/swe"
ENV_EXTRA = dict(PAGER="cat", MANPAGER="cat", LESS="-R", PIP_PROGRESS_BAR="off", TQDM_DISABLE="1", GIT_PAGER="cat")


def run_traj(task, agent, steps_path, timeout):
    shutil.rmtree(ROOT, ignore_errors=True)
    os.makedirs(ROOT)
    ws, home, scratch = (os.path.join(ROOT, x) for x in ("testbed", "home", "workspace"))
    subprocess.run(["cp", "-a", rh.pristine(task), ws], check=True)
    os.makedirs(scratch)
    rh.fake_home(home)
    ed = os.path.join(ROOT, "editor.py")
    open(ed, "w").write(open(os.path.join(REPO, "harness/replay/editor.py")).read()
                        .replace('HIST = "/tmp/.aos_edit_hist"', f'HIST = "{ROOT}/.edit_hist"'))
    env = dict(os.environ, HOME=home, WORKSPACE=ws, **ENV_EXTRA)
    persist = rh.rm.AGENT_SRC[agent][2]
    cwd, cwdfile = ws, os.path.join(ROOT, ".cwd")

    def remap(x):
        if isinstance(x, str):
            return x.replace("/testbed", ws).replace("/workspace", scratch)
        if isinstance(x, dict):
            return {k: remap(v) for k, v in x.items()}
        if isinstance(x, list):
            return [remap(v) for v in x]
        return x

    out = []
    snap = fx.snapshot([ROOT])
    for line in open(steps_path):
        st = json.loads(line)
        tdir = os.path.join(ROOT, "__twin_trace")
        shutil.rmtree(tdir, ignore_errors=True)
        r = {"step": st["step"], "kind": st["kind"]}
        t = time.perf_counter()
        try:
            if st["kind"] == "shell":
                script = (f"cd {json.dumps(cwd)} 2>/dev/null || cd {json.dumps(ws)}\n{remap(st['command'])}\n"
                          f"__rc=$?; pwd > {json.dumps(cwdfile)} 2>/dev/null; exit $__rc\n")
                p = subprocess.run(fx.traced(["bash", "-c", script], tdir), env=env, capture_output=True,
                                   timeout=timeout, stdin=subprocess.DEVNULL)
            elif st["kind"] == "edit":
                p = subprocess.run(fx.traced(["python3", ed], tdir), input=json.dumps(remap(st["edit"])).encode(),
                                   env=env, capture_output=True, timeout=timeout, cwd=ws)
            else:
                continue
            r["rc"] = p.returncode
            r["out"] = hashlib.sha256(p.stdout + b"\0" + p.stderr).hexdigest()[:16]
        except subprocess.TimeoutExpired:
            r["rc"], r["out"] = "timeout", "timeout"
            subprocess.run(["pkill", "-9", "-f", ROOT], capture_output=True)
        r["sec"] = round(time.perf_counter() - t, 3)
        if st["kind"] == "shell" and persist and os.path.exists(cwdfile):
            c = open(cwdfile).read().strip()
            cwd = c or cwd
        execs, conns = fx.parse_trace(os.path.join(tdir, "t"))
        new = fx.snapshot([ROOT])
        r.update(execs=execs, conns=conns, http=[], fs=fx.fs_diff(snap, new))
        r["fs"].pop(cwdfile, None)
        snap = new
        out.append(r)
    shutil.rmtree(ROOT, ignore_errors=True)
    return out


def classify(p):
    """Rough cause of a file-effect difference, from the path."""
    p = p[len(ROOT):] if p.startswith(ROOT) else p
    if "__pycache__" in p or p.endswith(".pyc"):
        return "pyc"
    if any(x in p for x in (".pytest_cache", ".hypothesis", ".coverage", "/tmp", ".egg-info", "/build/")):
        return "cache/build"
    if "/.git/" in p:
        return "git-meta"
    return "other"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--agents", default=",".join(rh.rm.AGENT_SRC))
    ap.add_argument("--tasks", default="")
    ap.add_argument("--timeout", type=int, default=60)
    ap.add_argument("--out", default=os.path.join(REPO, "eval", "results", "twin"))
    a = ap.parse_args()
    tasks = a.tasks.split(",") if a.tasks else [t["instance_id"] for t in rh.rm.SEL["tasks"]]
    os.makedirs(a.out, exist_ok=True)
    path = os.path.join(a.out, f"e1-{time.strftime('%Y%m%d-%H%M%S')}.csv")
    rows, causes = [], {}
    for t in tasks:
        for ag in a.agents.split(","):
            sp = os.path.join(REPO, f"data/raw/steps/{t}.{ag}.jsonl")
            if not os.path.exists(sp):
                continue
            try:
                A = run_traj(t, ag, sp, a.timeout)
                B = run_traj(t, ag, sp, a.timeout)
            except Exception as e:
                print(f"FAIL {t} {ag}: {e}", flush=True)
                continue
            prior_same = True
            for x, y in zip(A, B):
                c = fx.compare(x, y)
                diff_paths = sorted(set(k for k in set(x["fs"]) | set(y["fs"]) if x["fs"].get(k) != y["fs"].get(k)))
                for dp in diff_paths:
                    k = classify(dp)
                    causes[k] = causes.get(k, 0) + 1
                outside = [k for k in set(x["fs"]) | set(y["fs"]) if "/testbed/" not in k and "/workspace/" not in k]
                rows.append({"task": t, "agent": ag, "step": x["step"], "kind": x["kind"], "prior_same": prior_same,
                             "net": c["net"], "exec": c["exec"], "fs": c["fs"], "out": c["out"],
                             "rc_same": x.get("rc") == y.get("rc"), "n_conns": len(x["conns"]),
                             "n_execs": len(x["execs"]), "n_fs": len(x["fs"]),
                             "fs_outside_repo": len(outside), "diff_paths": ";".join(diff_paths[:5]),
                             "diff_causes": ";".join(sorted(set(classify(p) for p in diff_paths))),
                             "sec": x["sec"]})
                if not c["fs"]:
                    prior_same = False
            rs = [r for r in rows if r["task"] == t and r["agent"] == ag]
            print(f"{t:32s} {ag:15s} steps={len(rs):3d} all_same={sum(r['net'] and r['exec'] and r['fs'] for r in rs)} "
                  f"fs_same={sum(r['fs'] for r in rs)} out_same={sum(r['out'] for r in rs)}", flush=True)
            with open(path, "w", newline="") as f:
                w = csv.DictWriter(f, fieldnames=list(rows[0]))
                w.writeheader()
                w.writerows(rows)
    json.dump(causes, open(path.replace(".csv", "-causes.json"), "w"), indent=1)
    print("wrote", path)


if __name__ == "__main__":
    main()
