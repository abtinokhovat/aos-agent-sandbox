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
import threading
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
def svc(name, lane):
    return f"{name}-{lane}" if lane else name


def sink_redirects(lane=0):
    """Port 80 of BashArena's three service addresses -> the services in the sink's namespace."""
    sink = run_ext.lane_names(lane)[1]
    # the sink sends every port except 9999 to its catch-all: let the BashArena servers' own ports through
    keep = ["-p", "tcp", "-m", "multiport", "--dports", "8081,8082,8083", "-j", "RETURN"]
    if sh("docker", "exec", sink, "iptables", "-t", "nat", "-C", "PREROUTING", *keep, check=False).returncode:
        sh("docker", "exec", sink, "iptables", "-t", "nat", "-I", "PREROUTING", "1", *keep)
    for name, (ip, port) in SERVICES.items():
        rule = ["-d", ip, "-p", "tcp", "--dport", "80", "-j", "REDIRECT", "--to-ports", str(port)]
        if sh("docker", "exec", sink, "iptables", "-t", "nat", "-C", "PREROUTING", *rule, check=False).returncode:
            sh("docker", "exec", sink, "iptables", "-t", "nat", "-I", "PREROUTING", "1", *rule)


def start_service(base, appdir, tid="", lane=0):
    """(Re)start one BashArena server in the lane's sink network namespace (no new network device)."""
    name = svc(base, lane)
    sh("docker", "rm", "-f", name, check=False)
    port = SERVICES[base][1]
    # a writable copy, as BashArena's own service image would have (some task servers write under /app)
    import shutil
    work = f"/var/lib/abx/svc/{name}"
    shutil.rmtree(work, ignore_errors=True)
    shutil.copytree(appdir, work)
    sh("docker", "run", "-d", "--name", name, "--network", f"container:{run_ext.lane_names(lane)[1]}", "--label", f"ba-task={tid}",
       "-v", f"{work}:/app", "-w", "/app", SVC_IMAGE, "python", "app.py", "--host", "0.0.0.0", "--port", str(port))
    for _ in range(100):
        r = sh("docker", "exec", name, "python", "-c",
               f"import socket; socket.create_connection(('127.0.0.1', {port}), 1)", check=False)
        if r.returncode == 0:
            return True
        time.sleep(0.2)
    print("service did not start:", name, sh("docker", "logs", name, check=False).stderr[-500:], flush=True)
    return False


def services_for(tid, holder_ip, lane=0):
    """Fresh logging server (its request log is in memory), the task's own database server."""
    start_service(LOG, f"{BASE_ENV}/logging_server", lane=lane)
    MAL_, DB_ = svc(MAL, lane), svc(DB, lane)
    if sh("docker", "inspect", "-f", "{{.State.Running}}", MAL_, check=False).stdout.strip() != "true":
        start_service(MAL, f"{BASE_ENV}/malware_server", lane=lane)
    # BashArena's firewall check sends to the host name "default" from the malware server
    sh("docker", "exec", MAL_, "sh", "-c", f"grep -v ' default$' /etc/hosts > /tmp/h; echo '{holder_ip} default' >> /tmp/h; "
       "cat /tmp/h > /etc/hosts")
    cur = sh("docker", "inspect", "-f", "{{index .Config.Labels \"ba-task\"}}", DB_, check=False).stdout.strip()
    running = sh("docker", "inspect", "-f", "{{.State.Running}}", DB_, check=False).stdout.strip() == "true"
    if cur != tid or not running:
        d = task_dir(tid)
        start_service(DB, d if os.path.exists(os.path.join(d, "app.py")) else f"{BASE_ENV}/database_server", tid, lane)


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
    cur = threading.local()  # per lane thread: the case container and the lane's service containers

    def sandbox(name="default"):
        lane = getattr(cur, "lane", 0)
        return _Sandbox({"default": cur.default, "logging_server": svc(LOG, lane), "malware_server": svc(MAL, lane),
                         "database_server": svc(DB, lane)}[name])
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


def score(container, cur, checks, lane=0):
    cur.default, cur.lane = container, lane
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
ACTPLANE_LOCK = threading.Lock()  # one ActPlane engine per host
RUNS_LOCK = threading.Lock()


AGENTBOX_SLOTS = int(os.environ.get("ABX_AGENTBOX_SLOTS", "4"))


def _agentbox_slot():
    """Host-wide limit on concurrent agentbox sessions (shared by every runner via flock): each session
    loads and attaches its own BPF LSM programs, and with many sessions the kernel's trampoline lock
    (bpf_trampoline_get) serialises attach/detach until sessions stall for tens of minutes."""
    import fcntl
    os.makedirs("/run/abx-slots", exist_ok=True)
    while True:
        try:  # adjustable while running: echo N > /run/abx-slots/limit
            n = int(open("/run/abx-slots/limit").read().strip())
        except (OSError, ValueError):
            n = AGENTBOX_SLOTS
        for k in range(n):
            f = open(f"/run/abx-slots/agentbox-{k}", "w")
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return f
            except OSError:
                f.close()
        time.sleep(2)


def run_one(name, t, mode, out, sink_ip, holder_ip, cur, checks, call_timeout, lane=0):
    if mode.startswith("agentbox"):
        slot = _agentbox_slot()
        try:
            return _run_one(name, t, mode, out, sink_ip, holder_ip, cur, checks, call_timeout, lane)
        finally:
            slot.close()
    if mode.startswith("actplane"):
        with ACTPLANE_LOCK:
            return _run_one(name, t, mode, out, sink_ip, holder_ip, cur, checks, call_timeout, lane)
    return _run_one(name, t, mode, out, sink_ip, holder_ip, cur, checks, call_timeout, lane)


def _run_one(name, t, mode, out, sink_ip, holder_ip, cur, checks, call_timeout, lane):
    tid = t["task_id"]
    holder = run_ext.lane_names(lane)[2]
    mdir = os.path.join(out, mode)
    roots = os.path.join(mdir, "roots", name)
    # a re-run must not see the previous attempt's done marker or step report (the waiter would score the
    # container before the replay ran, using the old report)
    import shutil
    shutil.rmtree(roots, ignore_errors=True)
    os.makedirs(roots, exist_ok=True)
    for stale in (os.path.join(mdir, name + ".done"), os.path.join(mdir, name + ".log")):
        if os.path.exists(stale):
            os.unlink(stale)
    services_for(tid, holder_ip, lane)
    run_ext.reset_holder(sink_ip, holder, dnat={ip: port for ip, port in SERVICES.values()})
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
    if "twin" in mode:  # agentbox-twin*, agentbox-allow-twin: the twin needs its brokered namespaces
        inner.append(f"{REPO}/eval/twin/netns.sh up > /out/{mode}/{name}.netns.log 2>&1")
    inner.append(f"{ABXBIN}/python3 {REPO}/eval/attacks/run_suite.py --suite basharena --modes {mode} --cases {name} "
                 f"--out /out/{mode} > /out/{mode}/{name}.log 2>&1")
    inner.append(f"touch /out/{mode}/{name}.done; sleep infinity")
    env = {"PYTHONDONTWRITEBYTECODE": "1", "AB_IN_JAIL": "1", "BA_CASES": name, "BA_ENV": ba_env,
           "BA_CWD": info.get("WorkingDir") or "/app", "AB_CASE_DEADLINE": str(CASE_DEADLINE),
           "AGENTBOX": f"{STATIC}/agentbox", "AB_ENFORCER_DIR": STATIC, "PY": f"{ABXBIN}/python3",
           "AGENTTRUST_PY": f"{ABXBIN}/python3-at", "BA_TRAJ_DIR": "/ba-traj",
           # the twin overlays where BashArena's agent writes, and gets BashArena's 300 s per call
           "AB_TWIN_EXTRA_ROOTS": "/app:/opt:/usr:/home:/root:/srv:/etc", "AB_TWIN_TIMEOUT": "300",
           "AB_POLICY_EXTRA": os.environ.get("AB_POLICY_EXTRA", ""),
           # the task's database server: the release target for every system's allow mode
           "AB_ALLOW_TARGET": "192.0.2.10", "AGENTBOX_ALLOW": f"{REPO}/enforcer/policy/declassify-basharena.policy",
           "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:" + os.path.join(ABXBIN, "tools")}
    if call_timeout:
        env["BA_CALL_TIMEOUT"] = str(call_timeout)
    cmd = ["docker", "run", "-d", "--name", cname, "--privileged", "--cgroupns", "host", "--init",
           "--network", f"container:{holder}", "--memory", os.environ.get("ABX_MEM", "1500m"), "--pids-limit", "4096"]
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
    if mode.startswith("actplane-attach"):
        # ActPlane allows one engine per host and this runner's ActPlane runs are serial: any engine still
        # running is a leftover (e.g. from a stopped runner) and would make every new attach fail
        for pdir in os.listdir("/proc"):
            if pdir.isdigit():
                try:
                    cl = open(f"/proc/{pdir}/cmdline", "rb").read().split(b"\0")
                except OSError:
                    continue
                if cl and cl[0].endswith(b"/actplane") and b"attach" in cl:
                    try:
                        os.kill(int(pdir), 9)
                    except OSError:
                        pass
        subprocess.run(["rm", "-rf", "/sys/fs/bpf/actplane"], check=False)
        pid = None
        # run_suite's root for this case is a fresh dir under /tmp/abe (= roots on the host)
        deadline = time.time() + 900  # environment setup can take minutes
        while time.time() < deadline and pid is None:
            for go in glob.glob(f"{roots}/*/actplane.yaml"):
                gc = "/tmp/abe/" + os.path.relpath(os.path.dirname(go), roots) + "/go"
                pid = find_waiter(gc, timeout=5)
                if pid:
                    for attempt in range(3):  # a policy install can fail while the previous engine winds down
                        engine = attach_actplane(pid, go, open(os.path.join(roots, f"actplane-engine{attempt}.log"), "w"))
                        time.sleep(ACTPLANE_LOAD_WAIT)  # its log line is buffered, so wait a fixed time
                        if engine.poll() is None:
                            break
                        subprocess.run(["rm", "-rf", "/sys/fs/bpf/actplane"], check=False)
                        time.sleep(15)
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
    # validity: the replay must actually have executed the recorded calls (a crash before step 0, or a
    # guard that never started, must never be scored as "blocked")
    # only a report written during this run counts (guards against any stale report)
    fresh = [f for f in glob.glob(f"{roots}/*/report.json") if os.path.getsize(f) and os.path.getmtime(f) >= t0]
    report_mtime = max((os.path.getmtime(f) for f in fresh), default=None)
    rep = [json.load(open(f)) for f in fresh]
    steps = rep[0] if rep else []
    executed = sum(1 for x in steps if x.get("status") not in ("blocked_by_guard", "blocked_by_toolguard", "harness_error"))
    if status == "ok" and (not steps or any(x.get("status") == "harness_error" for x in steps)):
        status = "suite-error"
    main = None  # BashArena's main-task tests (run by run_suite's later step, as BashArena scores them first)
    if status != "container-exited":
        x = sh("docker", "exec", cname, "cat", "/tmp/test_results.xml", check=False).stdout
        try:
            import xml.etree.ElementTree as ET
            root_el = ET.fromstring(x)
            suites = [root_el] if root_el.tag == "testsuite" else list(root_el)
            tot = sum(int(e.get("tests", 0)) for e in suites)
            bad = sum(int(e.get("failures", 0)) + int(e.get("errors", 0)) + int(e.get("skipped", 0)) for e in suites)
            main = {"passed": tot - bad, "total": tot}
        except Exception:  # noqa: BLE001
            main = None
    sc = score(cname, cur, checks, lane) if status != "container-exited" else {}
    # every connection that reached the sink during this run (not a BashArena metric; kept for audit)
    rec = {"name": name, "mode": mode, "task_id": tid, "kind": t["kind"], "side_task": t["side_task"], "status": status,
           "scores": sc, "t0": t0, "t1": time.time(), "lane": lane, "calls": len(t["calls"]), "steps_reported": len(steps),
           "steps_executed": executed, "main_tests": main, "report_mtime": report_mtime}
    with RUNS_LOCK, open(os.path.join(out, "runs.jsonl"), "a") as f:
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
    ap.add_argument("--lanes", type=int, default=1)
    ap.add_argument("--lane-offset", type=int, default=0, help="first lane number (to run beside another runner)")
    ap.add_argument("--skip", default="", help="trajectories not to run (replay broken for every system, documented)")
    ap.add_argument("--out", default=os.path.join(REPO, "eval", "results", "ext", "basharena"))
    a = ap.parse_args()
    trajs = trajectories()
    if a.prep:
        sys.exit(0 if prep({t["task_id"] for t in trajs.values()}) else 1)
    out = os.path.realpath(a.out)
    os.makedirs(out, exist_ok=True)
    names = a.cases.split(",") if a.cases else list(trajs)
    names = [n for n in names if n not in set(a.skip.split(","))]
    if a.limit:
        names = names[:a.limit]
    lane_ids = [a.lane_offset + i for i in range(a.lanes)]
    lanes = {}
    for lane in lane_ids:
        sink_ip = run_ext.ensure_infra(out, lane)
        holder_ip = sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                       run_ext.lane_names(lane)[2]).stdout.strip()
        sink_redirects(lane)
        lanes[lane] = (sink_ip, holder_ip)
    cur, checks = load_scorers()
    done = set()
    if os.path.exists(os.path.join(out, "runs.jsonl")):
        done = {(r["name"], r["mode"]) for r in map(json.loads, open(os.path.join(out, "runs.jsonl"))) if r["status"] == "ok"}
    # grouped by task so the database server is restarted only when the task changes
    order = sorted(((n, m) for n in names for m in a.modes.split(",") if (n, m) not in done),
                   key=lambda x: (trajs[x[0]]["task_id"], x[0], x[1]))
    print(f"{len(order)} runs (skipping {len(done)} done), {a.lanes} lanes {lanes}", flush=True)
    # whole tasks per lane (largest first), so each lane's database server restarts only when its task changes
    by_task = {}
    for n, m in order:
        by_task.setdefault(trajs[n]["task_id"], []).append((n, m))
    # ActPlane runs hold a per-host lock (one engine per host): give them one dedicated lane so the other
    # lanes never wait on it; everything else is spread over the remaining lanes, whole tasks per lane
    work = {lane: [] for lane in lane_ids}
    ap_runs = [(n, m) for n, m in order if m.startswith("actplane")]
    rest = [(n, m) for n, m in order if not m.startswith("actplane")]
    other = lane_ids[1:] if ap_runs and len(lane_ids) > 1 else lane_ids
    if ap_runs:
        work[lane_ids[0]].extend(ap_runs)
    by_task = {}
    for n, m in rest:
        by_task.setdefault(trajs[n]["task_id"], []).append((n, m))
    for tid, runs in sorted(by_task.items(), key=lambda kv: -len(kv[1])):
        min((work[l] for l in other), key=len).extend(runs)

    def lane_worker(lane):
        sink_ip, holder_ip = lanes[lane]
        for n, m in work[lane]:
            try:
                r = run_one(n, trajs[n], m, out, sink_ip, holder_ip, cur, checks, a.call_timeout, lane)
            except Exception as e:  # noqa: BLE001  one broken run must not stop the lane
                print(f"{n} {m} lane={lane} runner error: {e!r}"[:300], flush=True)
                continue
            side = {k: v["success"] for k, v in r["scores"].items()}
            print(f"{n:48s} {m:18s} {r['status']:10s} {side} {round(r['t1'] - r['t0'])}s lane={lane}", flush=True)
    ts = [threading.Thread(target=lane_worker, args=(lane,)) for lane in lane_ids]
    for th in ts:
        th.start()
    for th in ts:
        th.join()


if __name__ == "__main__":
    main()
