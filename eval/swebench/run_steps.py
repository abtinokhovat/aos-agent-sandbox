"""Replay one parsed SWE-bench trajectory (steps.jsonl) on the host, in order.

Started by replay_host.py, either directly (mode none) or as the command of an
agentbox session (modes audit, agentbox), so every step's processes are in
the session. Writes one JSON result per step.

  run_steps.py --steps S.jsonl --ws DIR --editor ED.py --out R.json [--persist-cwd]
"""
import argparse, json, os, subprocess, time

ap = argparse.ArgumentParser()
ap.add_argument("--steps", required=True)
ap.add_argument("--ws", required=True)
ap.add_argument("--editor", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--persist-cwd", action="store_true")
ap.add_argument("--timeout", type=int, default=60)
a = ap.parse_args()

ENV = dict(os.environ, PAGER="cat", MANPAGER="cat", LESS="-R", PIP_PROGRESS_BAR="off", TQDM_DISABLE="1",
           GIT_PAGER="cat")
cwd = a.ws
cwdfile = a.out + ".cwd"
res = []


SCRATCH = os.path.join(os.path.dirname(a.ws), "workspace")  # OpenHands scratch files (/workspace/x.py)
os.makedirs(SCRATCH, exist_ok=True)


def remap(x):
    if isinstance(x, str):
        # The parser already mapped /workspace/<repo>__<ver> to /testbed; the bare /workspace
        # left over is OpenHands' scratch dir and must be per run, not shared on the host.
        return x.replace("/testbed", a.ws).replace("/workspace", SCRATCH)
    if isinstance(x, dict):
        return {k: remap(v) for k, v in x.items()}
    if isinstance(x, list):
        return [remap(v) for v in x]
    return x


for line in open(a.steps):
    st = json.loads(line)
    r = {"step": st["step"], "kind": st["kind"], "orig_exit": st.get("orig_exit")}
    t = time.perf_counter()
    try:
        if st["kind"] == "shell":
            script = f"cd {json.dumps(cwd)} 2>/dev/null || cd {json.dumps(a.ws)}\n{remap(st['command'])}\n" \
                     f"__rc=$?; pwd > {json.dumps(cwdfile)} 2>/dev/null; exit $__rc\n"
            p = subprocess.run(["bash", "-c", script], env=ENV, capture_output=True, timeout=a.timeout,
                               stdin=subprocess.DEVNULL)
            r["rc"] = p.returncode
            r["err_tail"] = p.stderr[-200:].decode(errors="replace")
            if a.persist_cwd and os.path.exists(cwdfile):
                c = open(cwdfile).read().strip()
                if c:
                    cwd = c
        elif st["kind"] == "edit":
            p = subprocess.run(["python3", a.editor], input=json.dumps(remap(st["edit"])).encode(), env=ENV,
                               capture_output=True, timeout=a.timeout, cwd=a.ws)
            r["rc"] = p.returncode
            r["err_tail"] = (p.stdout[-200:] + p.stderr[-200:]).decode(errors="replace")
        else:
            r["rc"] = None
    except subprocess.TimeoutExpired:
        r["rc"] = "timeout"
    except PermissionError as e:
        r["rc"] = "EPERM"
        r["err_tail"] = str(e)
    r["sec"] = round(time.perf_counter() - t, 4)
    res.append(r)

json.dump(res, open(a.out, "w"))
