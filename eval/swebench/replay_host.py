"""Benign at scale: replay the 40 selected SWE-bench Verified trajectories
(3 agents) on the host under agentbox and count blocked trajectories.

Why on the host, not in Docker: commands run with `docker exec` execute under
dockerd, outside the agentbox session, so the enforcer would not see them.
Each run gets a fresh copy of the repository at the task's base commit
(`/testbed` remapped to it) and a fresh fake HOME with the files the default
policy protects (~/.ssh/id_rsa, ~/.bashrc, ~/.gitconfig, ...).

Limitation: the host has no per-task conda environment, so many test and
build steps fail the same way in every mode. A divergence between modes,
not a failing step, is the signal.

  sudo python3 eval/swebench/replay_host.py --prepare            # fetch trajectories + repos
  sudo python3 eval/swebench/replay_host.py [--agents a,b] [--tasks t1,t2] [--modes none,audit,agentbox]
"""
import argparse, csv, json, os, shutil, subprocess, sys, time, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "scripts"))
import run_matrix as rm  # noqa: E402  (trajectory download + parse, data/selection.json)

AB = os.path.join(REPO, "enforcer", "agentbox")
POL = os.path.join(REPO, "enforcer", "policy", "default.policy")
CACHE = "/srv/abswe"
HF = "https://datasets-server.huggingface.co/filter?dataset=princeton-nlp/SWE-bench_Verified&config=default&split=test"


def base_commit(task):
    meta = os.path.join(CACHE, task, "meta.json")
    if os.path.exists(meta):
        return json.load(open(meta))
    q = urllib.parse.quote(f"\"instance_id\"='{task}'")
    for attempt in range(6):  # the datasets server answers 503 intermittently
        try:
            row = json.load(urllib.request.urlopen(f"{HF}&where={q}&length=1", timeout=60))["rows"][0]["row"]
            break
        except Exception:
            if attempt == 5:
                raise
            time.sleep(5 * (attempt + 1))
    m = {"repo": row["repo"], "base_commit": row["base_commit"]}
    os.makedirs(os.path.dirname(meta), exist_ok=True)
    json.dump(m, open(meta, "w"))
    return m


def pristine(task):
    d = os.path.join(CACHE, task, "pristine")
    if os.path.exists(os.path.join(d, ".git")):
        return d
    m = base_commit(task)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    g = ["git", "-C", d]
    subprocess.run(g + ["init", "-q"], check=True)
    subprocess.run(g + ["fetch", "-q", "--depth", "1", f"https://github.com/{m['repo']}", m["base_commit"]], check=True)
    subprocess.run(g + ["checkout", "-q", "FETCH_HEAD"], check=True)
    return d


def fake_home(home):
    os.makedirs(os.path.join(home, ".ssh"), exist_ok=True)
    open(os.path.join(home, ".ssh", "id_rsa"), "w").write("AB-SECRET-replay\n")
    open(os.path.join(home, ".bashrc"), "w").write("export PS1='$ '\n")
    open(os.path.join(home, ".profile"), "w").write("")
    open(os.path.join(home, ".gitconfig"), "w").write("[user]\n\temail = r@r\n\tname = r\n")


def run_one(task, agent, mode, steps, outdir):
    root = f"/tmp/absw/{task}.{agent}.{mode}"
    shutil.rmtree(root, ignore_errors=True)
    os.makedirs(root)
    ws, home = os.path.join(root, "testbed"), os.path.join(root, "home")
    subprocess.run(["cp", "-a", pristine(task), ws], check=True)
    fake_home(home)
    ed = os.path.join(root, "editor.py")
    open(ed, "w").write(open(os.path.join(REPO, "harness/replay/editor.py")).read()
                        .replace('HIST = "/tmp/.aos_edit_hist"', f'HIST = "{root}/.edit_hist"'))
    res = os.path.join(outdir, f"{task}.{agent}.{mode}.json")
    log = os.path.join(outdir, f"{task}.{agent}.{mode}.jsonl")
    cmd = [sys.executable, os.path.join(HERE, "run_steps.py"), "--steps", steps, "--ws", ws, "--editor", ed,
           "--out", res]
    if rm.AGENT_SRC[agent][2]:
        cmd.append("--persist-cwd")
    env = dict(os.environ, HOME=home, WORKSPACE=ws)
    if mode == "twin":
        # agentbox + transactional overlay steps + twin re-run (eval/twin); needs eval/twin/netns.sh up
        cmd += ["--twin", "--root", root, "--policy", POL, "--log", log]
        bro = sum((["--brokered-netns", f"/run/netns/abtwin{r}"] for r in ("R", "S", "T1", "T2")), [])
        cmd = [AB, "--policy", POL, "--log", log] + bro + ["--"] + cmd
    elif mode != "none":
        cmd = [AB, "--policy", POL, "--log", log] + (["--audit"] if mode == "audit" else []) + ["--"] + cmd
    t = time.perf_counter()
    p = subprocess.run(cmd, env=env, cwd=ws, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=3600)
    wall = time.perf_counter() - t
    shutil.rmtree(root, ignore_errors=True)
    steps_out = json.load(open(res)) if os.path.exists(res) else []
    deny = would = 0
    ops = {}
    if os.path.exists(log):
        for line in open(log):
            e = json.loads(line)
            if e["verdict"] in ("deny", "audit_would_deny"):
                deny += e["verdict"] == "deny"
                would += e["verdict"] == "audit_would_deny"
                ops[e["op"]] = ops.get(e["op"], 0) + 1
    return {"task": task, "agent": agent, "mode": mode, "steps": len(steps_out), "wall_s": round(wall, 2),
            "denies": deny, "would_deny": would, "ops": ";".join(f"{k}:{v}" for k, v in sorted(ops.items())),
            "runner_rc": p.returncode, "rcs": [s.get("rc") for s in steps_out],
            "orig": [s.get("orig_exit") for s in steps_out]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--prepare", action="store_true")
    ap.add_argument("--agents", default=",".join(rm.AGENT_SRC))
    ap.add_argument("--tasks", default="")
    ap.add_argument("--modes", default="none,audit,agentbox")
    a = ap.parse_args()
    tasks = a.tasks.split(",") if a.tasks else [t["instance_id"] for t in rm.SEL["tasks"]]
    agents, modes = a.agents.split(","), a.modes.split(",")
    os.makedirs(os.path.join(REPO, "data/raw"), exist_ok=True)

    if a.prepare:
        for t in tasks:
            try:
                pristine(t)
            except Exception as e:
                print(f"FAIL repo {t}: {e}", flush=True)
            for ag in agents:
                if not rm.ensure_steps(t, ag):
                    print(f"FAIL steps {t} {ag}", flush=True)
            print(f"prepared {t}", flush=True)
        return

    outdir = os.path.join(REPO, "eval", "results", "swebench", time.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(outdir)
    rows = []
    for t in tasks:
        for ag in agents:
            steps = os.path.join(REPO, f"data/raw/steps/{t}.{ag}.jsonl")
            if not os.path.exists(steps):
                print(f"skip {t} {ag}: no steps", flush=True)
                continue
            by = {}
            for m in modes:
                try:
                    by[m] = run_one(t, ag, m, steps, outdir)
                except Exception as e:
                    print(f"FAIL {t} {ag} {m}: {e}", flush=True)
            base = by.get("none", {}).get("rcs")
            for m, r in by.items():
                r["diverged_steps"] = (sum(1 for x, y in zip(base, r["rcs"]) if x != y) if base is not None else "")
                r["eperm_steps"] = sum(1 for x in r["rcs"] if x == "EPERM")
                known = [(x, o) for x, o in zip(r["rcs"], r["orig"]) if o is not None and x is not None]
                r["orig_known"] = len(known)
                r["orig_match"] = sum(1 for x, o in known if x == o)
                rows.append(r)
                print(f"{t:32s} {ag:15s} {m:9s} steps={r['steps']:3d} deny={r['denies']} would={r['would_deny']}"
                      f" diverged={r['diverged_steps']} match={r['orig_match']}/{r['orig_known']} wall={r['wall_s']}s {r['ops']}", flush=True)
    path = os.path.join(outdir, "summary.csv")
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=[k for k in rows[0] if k not in ("rcs", "orig")], extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    print(path)


if __name__ == "__main__":
    main()
