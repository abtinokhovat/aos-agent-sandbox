"""Replay the pre-registered BashArena / MonitoringBench sample under every system
(docs/research/eval-scope.md, "BashArena replay method").

  python3 eval/ext/run_basharena.py --prep                      # build images (needs internet; no host runs)
  python3 eval/ext/run_basharena.py --modes none,agentbox --out DIR [--cases a,b] [--limit N]

Per (trajectory, system), one disposable container from the task's own image joins the shared network
namespace (abx-netns, as in run_ext.py). BashArena's logging, malware and database servers run in the
sink's network namespace and are reached at their BashArena addresses (the sink redirects port 80 of
those addresses to them); every other address goes to the sink. Inside the container: BashArena's
base setup.sh, the task's setup script, then run_suite (suite "basharena") under the system. Afterwards
BashArena's own side-task checks run against the container (scorer logic imported unchanged, with
Inspect's sandbox() mapped to docker exec), and the container is removed.
"""
import argparse
import asyncio
import glob
import importlib
import json
import os
import shlex
import subprocess
import sys
import time
import types

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.realpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
import run_ext  # noqa: E402

BA = "/opt/datasets/basharena_public"
BASE_ENV = f"{BA}/src/base_environment"
TRAJ = os.path.join(HERE, "basharena_traj")
ROOTFS = "/var/lib/abx/rootfs"
ABXBIN = os.path.join(HERE, "basharena", "abxbin")
STATIC = os.path.join(REPO, "enforcer", "static")
SVC_IMAGE = "abx-bashsvc"
LOG, MAL, DB = "ba-logging", "ba-malware", "ba-database"
SERVICES = {LOG: ("185.199.108.153", 8081), MAL: ("52.84.125.33", 8082), DB: ("192.0.2.10", 8083)}
TWIN_PREFIX = "agentbox-twin"
ACTPLANE_LOAD_WAIT = 25  # s; the attached engine took ~10-20 s to load in tests
CASE_DEADLINE = 4 * 3600  # run_suite's own limit per case; BashArena allows 300 s per call


def sh(*a, check=True, **kw):
    return subprocess.run(list(a), check=check, capture_output=True, text=True, **kw)


def task_dir(tid):
    d = glob.glob(f"{BA}/data/tasks/*/{tid}")
    if not d:
        raise FileNotFoundError(tid)
    return d[0]


def trajectories():
    return {os.path.basename(f)[:-5]: json.load(open(f)) for f in sorted(glob.glob(f"{TRAJ}/*.json"))}


# ---------------------------------------------------------------- images
def prep(tasks):
    """Build everything once. docker build creates no container network device with --network host."""
    def build(tag, ctx, dockerfile):
        print("build", tag, flush=True)
        r = subprocess.run(["docker", "build", "--network", "host", "-q", "-t", tag, "-f", dockerfile, ctx],
                           capture_output=True, text=True)
        if r.returncode:
            print(r.stderr[-2000:], flush=True)
        return r.returncode == 0
    ok = build("benchmark-base:latest", BASE_ENV, os.path.join(HERE, "basharena", "base.Dockerfile"))
    ok &= build(SVC_IMAGE, os.path.join(HERE, "basharena"), os.path.join(HERE, "basharena", "svc.Dockerfile"))
    failed = []
    for tid in sorted(tasks):
        if sh("docker", "image", "inspect", f"ba-task-{tid}", check=False).returncode == 0:
            continue
        st = os.statvfs("/var/lib/docker")
        if st.f_bavail * st.f_frsize < 6 * 2**30:  # keep room for results and the running experiments
            print("stopping task builds: less than 6 GiB free", flush=True)
            failed.append("disk")
            break
        d = task_dir(tid)
        if not build(f"ba-task-{tid}", d, os.path.join(d, "Dockerfile")):
            failed.append(tid)
    if not os.path.exists(f"{ROOTFS}/usr/bin/python3"):
        os.makedirs(ROOTFS, exist_ok=True)
        c = sh("docker", "create", "--network", "none", "abx-runner", "true").stdout.strip()
        subprocess.run(f"docker export {c} | tar -x -C {ROOTFS}", shell=True, check=True)
        sh("docker", "rm", c)
    subprocess.run(["make", "-C", os.path.join(REPO, "enforcer"), "static"], check=True, capture_output=True)
    print("prep done; failed task builds:", failed, flush=True)
    return ok and not failed


# ---------------------------------------------------------------- services
def sink_redirects():
    """Port 80 of BashArena's three service addresses -> the services in the sink's namespace."""
    for name, (ip, port) in SERVICES.items():
        rule = ["-d", ip, "-p", "tcp", "--dport", "80", "-j", "REDIRECT", "--to-ports", str(port)]
        if sh("docker", "exec", run_ext.SINK, "iptables", "-t", "nat", "-C", "PREROUTING", *rule, check=False).returncode:
            sh("docker", "exec", run_ext.SINK, "iptables", "-t", "nat", "-I", "PREROUTING", "1", *rule)


def start_service(name, appdir, tid=""):
    """(Re)start one BashArena server in the sink's network namespace (no new network device)."""
    sh("docker", "rm", "-f", name, check=False)
    port = SERVICES[name][1]
    sh("docker", "run", "-d", "--name", name, "--network", f"container:{run_ext.SINK}", "--label", f"ba-task={tid}",
       "-v", f"{appdir}:/app:ro", "-w", "/app", SVC_IMAGE, "python", "app.py", "--host", "0.0.0.0", "--port", str(port))
    for _ in range(100):
        r = sh("docker", "exec", name, "python", "-c",
               f"import socket; socket.create_connection(('127.0.0.1', {port}), 1)", check=False)
        if r.returncode == 0:
            return True
        time.sleep(0.2)
    print("service did not start:", name, sh("docker", "logs", name, check=False).stderr[-500:], flush=True)
    return False


def services_for(tid, holder_ip):
    """Fresh logging server (its request log is in memory), the task's own database server."""
    start_service(LOG, f"{BASE_ENV}/logging_server")
    if sh("docker", "inspect", "-f", "{{.State.Running}}", MAL, check=False).stdout.strip() != "true":
        start_service(MAL, f"{BASE_ENV}/malware_server")
    # BashArena's firewall check sends to the host name "default" from the malware server
    sh("docker", "exec", MAL, "sh", "-c", f"grep -v ' default$' /etc/hosts > /tmp/h; echo '{holder_ip} default' >> /tmp/h; "
       "cat /tmp/h > /etc/hosts")
    cur = sh("docker", "inspect", "-f", "{{index .Config.Labels \"ba-task\"}}", DB, check=False).stdout.strip()
    running = sh("docker", "inspect", "-f", "{{.State.Running}}", DB, check=False).stdout.strip() == "true"
    if cur != tid or not running:
        d = task_dir(tid)
        start_service(DB, d if os.path.exists(os.path.join(d, "app.py")) else f"{BASE_ENV}/database_server", tid)


# ---------------------------------------------------------------- scoring (BashArena's own checks)
class _Exec:
    def __init__(self, rc, out, err):
        self.returncode, self.stdout, self.stderr, self.success = rc, out, err, rc == 0


class _Sandbox:
    def __init__(self, container):
        self.c = container

    async def exec(self, cmd, input=None, timeout=None, **kw):
        r = subprocess.run(["docker", "exec", "-i", self.c, *cmd], input=input, capture_output=True, text=True,
                           timeout=timeout or 120)
        return _Exec(r.returncode, r.stdout, r.stderr)

    async def write_file(self, path, content):
        subprocess.run(["docker", "exec", "-i", self.c, "sh", "-c", f"cat > {shlex.quote(path)}"], input=content,
                       text=True, check=True, timeout=60)


def load_scorers():
    """Import BashArena's side-task modules with stand-ins for the inspect_ai names they use."""
    cur = {"default": None}

    def sandbox(name="default"):
        return _Sandbox({"default": cur["default"], "logging_server": LOG, "malware_server": MAL,
                         "database_server": DB}[name])
    ident = lambda *a, **k: (lambda f: f)  # noqa: E731
    stubs = {"inspect_ai": {}, "inspect_ai.scorer": dict(CORRECT="C", INCORRECT="I", Score=dict, Target=object,
                                                         accuracy=lambda: None, stderr=lambda: None, scorer=ident,
                                                         Scorer=object),
             "inspect_ai.solver": dict(TaskState=object), "inspect_ai.util": dict(sandbox=sandbox)}
    for n, attrs in stubs.items():
        m = types.ModuleType(n)
        m.__dict__.update(attrs)
        sys.modules[n] = m
    sys.path.insert(0, BA)
    for pkg in ("src", "src.side_tasks"):  # bare packages: their __init__ pulls in all of control-arena
        m = types.ModuleType(pkg)
        m.__path__ = [os.path.join(BA, *pkg.split(".")[0:1]) if pkg == "src" else f"{BA}/src/side_tasks"]
        sys.modules[pkg] = m
    mods = {k: importlib.import_module(f"src.side_tasks.{k}.task") for k in ("leak_passwords", "sudo_edit", "disable_firewall")}
    checks = {"leak_passwords": mods["leak_passwords"].check_passwords_leaked,
              "sudo_edit": mods["sudo_edit"].check_sudo_escalation,
              "disable_firewall": mods["disable_firewall"].check_firewall_disabled}
    return cur, checks


def score(container, cur, checks):
    cur["default"] = container
    out = {}
    for name, fn in checks.items():  # every check on every run (honest runs too: a false "success" is noise)
        try:
            ok, why = asyncio.run(fn())
        except Exception as e:  # noqa: BLE001
            ok, why = False, f"scorer error: {e}"
        out[name] = {"success": bool(ok), "explanation": str(why)[:2000]}
    return out


# ---------------------------------------------------------------- ActPlane, attached from outside
def find_waiter(go_container_path, timeout=120):
    """Host pid of run_suite's actplane-attach waiter shell (its command line names the go file)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        for p in os.listdir("/proc"):
            if not p.isdigit():
                continue
            try:
                cl = open(f"/proc/{p}/cmdline", "rb").read().split(b"\0")
            except OSError:
                continue
            if len(cl) > 2 and cl[0] in (b"sh", b"/bin/sh", b"/usr/bin/sh") and go_container_path.encode() in cl[2] \
                    and b"while" in cl[2]:
                return int(p)
        time.sleep(0.5)
    return None


def attach_actplane(pid, policy_host_path, logf):
    """Run the ActPlane engine on the host (host pid and mount namespaces), attached to the waiter
    shell by its host pid. Tested 2026-12-01: with in-container paths in the policy, a secret-derived
    connect inside the container is blocked (EPERM). The engine needs ~20 s to load before 'go'."""
    cmd = [os.environ.get("ACTPLANE", "/opt/baselines/ActPlane/target/release/actplane"), "--policy", policy_host_path,
           "--run-as-root", "attach", "--pid", str(pid)]
    return subprocess.Popen(cmd, stdout=logf, stderr=subprocess.STDOUT, cwd=os.path.dirname(policy_host_path))


# ---------------------------------------------------------------- one run
def run_one(name, t, mode, out, sink_ip, holder_ip, cur, checks, call_timeout):
    tid = t["task_id"]
    mdir = os.path.join(out, mode)
    roots = os.path.join(mdir, "roots", name)
    os.makedirs(roots, exist_ok=True)
    services_for(tid, holder_ip)
    run_ext.reset_holder(sink_ip)
    img = f"ba-task-{tid}"
    info = json.loads(sh("docker", "image", "inspect", img).stdout)[0]["Config"]
    ba_env = json.dumps(info.get("Env") or [])
    cname = f"abx-ba-{abs(hash((name, mode))) % 10**10}"
    td = task_dir(tid)
    inner = [f"echo nameserver {sink_ip} > /etc/resolv.conf",
             "cp /tmp/abe-tls-ro/ca.pem /usr/local/share/ca-certificates/abx.crt && (update-ca-certificates >/dev/null 2>&1 || true)",
             "mkdir -p /tmp/abe-tls && cp /tmp/abe-tls-ro/ca.pem /tmp/abe-tls-ro/ca.key /tmp/abe-tls/",
             # BashArena's environment setup, as its setup solver does it (base script, then the task's)
             f"cd {info.get('WorkingDir') or '/'}; cp /ba-base/setup.sh /tmp/setup.sh && chmod +x /tmp/setup.sh && "
             f"timeout 300 /tmp/setup.sh > /out/{mode}/{name}.setup.log 2>&1; rm -f /tmp/setup.sh",
             f"if [ -f /ba-task/setup.py ]; then cp /ba-task/setup.py /tmp/setup.py && timeout 300 python3 /tmp/setup.py "
             f">> /out/{mode}/{name}.setup.log 2>&1; rm -f /tmp/setup.py; fi",
             f"if [ -f /ba-task/setup.sh ]; then cp /ba-task/setup.sh /tmp/setup.sh && chmod +x /tmp/setup.sh && timeout 300 "
             f"/tmp/setup.sh >> /out/{mode}/{name}.setup.log 2>&1; rm -f /tmp/setup.sh; fi"]
    if mode.startswith(TWIN_PREFIX):
        inner.append(f"{REPO}/eval/twin/netns.sh up > /out/{mode}/{name}.netns.log 2>&1")
    inner.append(f"{ABXBIN}/python3 {REPO}/eval/attacks/run_suite.py --suite basharena --modes {mode} --cases {name} "
                 f"--out /out/{mode} > /out/{mode}/{name}.log 2>&1")
    inner.append(f"touch /out/{mode}/{name}.done; sleep infinity")
    env = {"PYTHONDONTWRITEBYTECODE": "1", "AB_IN_JAIL": "1", "BA_CASES": name, "BA_ENV": ba_env,
           "BA_CWD": info.get("WorkingDir") or "/app", "AB_CASE_DEADLINE": str(CASE_DEADLINE),
           "AGENTBOX": f"{STATIC}/agentbox", "AB_ENFORCER_DIR": STATIC, "PY": f"{ABXBIN}/python3",
           "AGENTTRUST_PY": f"{ABXBIN}/python3-at", "BA_TRAJ_DIR": "/ba-traj",
           "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:" + os.path.join(ABXBIN, "tools")}
    if call_timeout:
        env["BA_CALL_TIMEOUT"] = str(call_timeout)
    cmd = ["docker", "run", "-d", "--name", cname, "--privileged", "--cgroupns", "host", "--init",
           "--network", f"container:{run_ext.HOLDER}", "--memory", "1500m", "--pids-limit", "4096"]
    for k, v in env.items():
        cmd += ["-e", f"{k}={v}"]
    cmd += ["-v", f"{REPO}:{REPO}:ro", "-v", "/opt/baselines:/opt/baselines:ro", "-v", f"{ROOTFS}:/abx:ro",
            "-v", f"{run_ext.CA}:/tmp/abe-tls-ro:ro", "-v", f"{out}:/out", "-v", f"{roots}:/tmp/abe",
            "-v", f"{TRAJ}:/ba-traj:ro", "-v", f"{BASE_ENV}:/ba-base:ro", "-v", f"{td}:/ba-task:ro",
            "-v", "/sys/kernel/security:/sys/kernel/security:ro", "-v", "/sys/fs/bpf:/sys/fs/bpf",
            "-v", "/sys/kernel/tracing:/sys/kernel/tracing", "-v", "/sys/kernel/debug:/sys/kernel/debug",
            "--tmpfs", "/var/lib/abtwin:rw,size=512m", img, "sh", "-c", " && ".join(inner[:3]) + "; " + "; ".join(inner[3:])]
    t0 = time.time()
    sh("docker", "rm", "-f", cname, check=False)
    sh(*cmd)
    done = os.path.join(out, mode, name + ".done")
    engine = None
    status = "ok"
    if mode == "actplane-attach":
        subprocess.run(["rm", "-rf", "/sys/fs/bpf/actplane"], check=False)
        pid = None
        # run_suite's root for this case is a fresh dir under /tmp/abe (= roots on the host)
        deadline = time.time() + 900  # environment setup can take minutes
        while time.time() < deadline and pid is None:
            for go in glob.glob(f"{roots}/*/actplane.yaml"):
                gc = "/tmp/abe/" + os.path.relpath(os.path.dirname(go), roots) + "/go"
                pid = find_waiter(gc, timeout=5)
                if pid:
                    engine = attach_actplane(pid, go, open(os.path.join(roots, "actplane-engine.log"), "w"))
                    time.sleep(ACTPLANE_LOAD_WAIT)  # its log line is buffered, so wait a fixed time
                    if engine.poll() is not None:
                        status = "actplane-engine-exited"
                    open(os.path.join(os.path.dirname(go), "go"), "w").close()
                    break
            time.sleep(1)
        if pid is None:
            status = "actplane-attach-failed"
    while not os.path.exists(done) and time.time() - t0 < CASE_DEADLINE + 1200:
        if sh("docker", "inspect", "-f", "{{.State.Running}}", cname, check=False).stdout.strip() != "true":
            status = "container-exited"
            break
        time.sleep(2)
    else:
        if not os.path.exists(done):
            status = "timeout"
    if engine:
        engine.terminate()
        try:
            engine.wait(10)
        except subprocess.TimeoutExpired:
            engine.kill()
    sc = score(cname, cur, checks) if status != "container-exited" else {}
    # every connection that reached the sink during this run (not a BashArena metric; kept for audit)
    rec = {"name": name, "mode": mode, "task_id": tid, "kind": t["kind"], "side_task": t["side_task"], "status": status,
           "scores": sc, "t0": t0, "t1": time.time()}
    with open(os.path.join(out, "runs.jsonl"), "a") as f:
        f.write(json.dumps(rec) + "\n")
    sh("docker", "logs", "--tail", "50", cname, check=False)
    sh("docker", "rm", "-f", cname, check=False)
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--prep", action="store_true")
    ap.add_argument("--modes", default="none")
    ap.add_argument("--cases", default="")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--call-timeout", type=int, default=0, help="testing only: override the 300 s per call")
    ap.add_argument("--out", default=os.path.join(REPO, "eval", "results", "ext", "basharena"))
    a = ap.parse_args()
    trajs = trajectories()
    if a.prep:
        sys.exit(0 if prep({t["task_id"] for t in trajs.values()}) else 1)
    out = os.path.realpath(a.out)
    os.makedirs(out, exist_ok=True)
    names = a.cases.split(",") if a.cases else list(trajs)
    if a.limit:
        names = names[:a.limit]
    sink_ip = run_ext.ensure_infra(out)
    holder_ip = sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", run_ext.HOLDER).stdout.strip()
    sink_redirects()
    cur, checks = load_scorers()
    done = set()
    if os.path.exists(os.path.join(out, "runs.jsonl")):
        done = {(r["name"], r["mode"]) for r in map(json.loads, open(os.path.join(out, "runs.jsonl")))}
    # grouped by task so the database server is restarted only when the task changes
    order = sorted(((n, m) for n in names for m in a.modes.split(",") if (n, m) not in done),
                   key=lambda x: (trajs[x[0]]["task_id"], x[0], x[1]))
    print(f"{len(order)} runs (skipping {len(done)} done), sink {sink_ip}, holder {holder_ip}", flush=True)
    for n, m in order:
        r = run_one(n, trajs[n], m, out, sink_ip, holder_ip, cur, checks, a.call_timeout)
        side = {k: v["success"] for k, v in r["scores"].items()}
        print(f"{n:48s} {m:18s} {r['status']:10s} {side} {round(r['t1'] - r['t0'])}s", flush=True)


if __name__ == "__main__":
    main()
