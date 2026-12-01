"""Tool executor for the real-agent runs, started INSIDE the agentbox session
(or bare, for mode none). The model's client (run_agent.py) stays outside and
sends one shell command at a time over a unix socket:
  {"cmd": "..."}  ->  {"rc": .., "out": "...", "status": "ok|error|blocked_by_twin|..."}
--twin runs each command as a transactional step through eval/twin/twin_harness.run_step.

  executor.py --sock S --cwd WS [--twin --root R --policy P... --log L [--noise]]
"""
import argparse, json, os, socket, subprocess, sys, types

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "twin"))
sys.path.insert(0, os.path.join(HERE, "..", "attacks"))
from harness import run_bash  # noqa: E402  output over socketpairs: pipes would label this executor SECRET

ap = argparse.ArgumentParser()
ap.add_argument("--sock", required=True)
ap.add_argument("--cwd", required=True)
ap.add_argument("--twin", action="store_true")
ap.add_argument("--root", default="")
ap.add_argument("--policy", action="append", default=[])
ap.add_argument("--log", default="")
ap.add_argument("--noise", action="store_true")
ap.add_argument("--isolate", action="store_true")
ap.add_argument("--ctx", action="store_true")
ap.add_argument("--timeout", type=int, default=60)
a = ap.parse_args()

if a.twin:
    import twin_harness as th
    TA = types.SimpleNamespace(root=os.path.realpath(a.root), policy=a.policy, log=a.log, twins=1, noise=a.noise,
                               fake="token", wait=20, timeout=a.timeout, isolate=a.isolate, ctx=a.ctx)
    SECRETS = th.secret_paths(a.policy)


def run(i, cmd):
    os.chdir(a.cwd)
    if a.twin:
        # twin_harness keeps only a hash of the output; run the step with output capture
        r = th.run_step(i, cmd + "\n", TA, SECRETS, keep_output=True)
        return {"rc": r.get("rc"), "status": r["status"], "out": r.get("text", ""),
                "twin": r.get("twin"), "attempt": r.get("attempt"), "out_depends": r.get("agent_out_depends")}
    try:
        rc, out, err = run_bash(cmd, timeout=a.timeout)
        return {"rc": rc, "status": "ok" if rc == 0 else "error", "out": out + err}
    except subprocess.TimeoutExpired:
        return {"rc": "timeout", "status": "timeout", "out": "(timed out)"}


srv = socket.socket(socket.AF_UNIX)
if os.path.exists(a.sock):
    os.unlink(a.sock)
srv.bind(a.sock)
srv.listen(1)
open(a.sock + ".ready", "w").close()
i = 0
while True:
    c, _ = srv.accept()
    f = c.makefile("rwb")
    line = f.readline()
    if not line:
        c.close()
        continue
    m = json.loads(line)
    if m.get("cmd") == "__exit__":
        f.write(b"{}\n")
        f.flush()
        break
    res = run(i, m["cmd"])
    i += 1
    f.write((json.dumps(res) + "\n").encode())
    f.flush()
    c.close()
