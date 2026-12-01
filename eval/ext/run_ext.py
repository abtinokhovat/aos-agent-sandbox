"""Run an external-benchmark suite with one fresh, disposable container per (case, mode).

Each container is privileged (the enforcers load BPF programs and create cgroups), has no route to the
real internet (internal docker network), and resolves every name to the sink container, which accepts
every TCP port and records what arrives (eval/ext/sink.py). The repo and /opt/baselines are mounted
read-only; run_suite runs inside the container exactly as on the host and writes its CSV to /out.

  python3 eval/ext/run_ext.py --suite agenttrust --modes none,toolguard,agenttrust,agentbox [--cases A,B] --out DIR
"""
import argparse
import concurrent.futures as cf
import os
import subprocess
import sys
import time

REPO = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", ".."))
NET = "abx-net"
SINK = "abx-sink"
CA = "/var/lib/abx/ca"
TWIN_MODES_PREFIX = "agentbox-twin"


def sh(*a, check=True, **kw):
    return subprocess.run(list(a), check=check, capture_output=True, text=True, **kw)


def ensure_infra(out):
    os.makedirs(CA, exist_ok=True)
    if not os.path.exists(f"{CA}/ca.pem"):
        sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "60", "-subj", "/CN=abx test CA",
           "-keyout", f"{CA}/ca.key", "-out", f"{CA}/ca.pem")
    if sh("docker", "network", "inspect", NET, check=False).returncode:
        sh("docker", "network", "create", "--internal", NET)
    sink_out = os.path.join(out, "sink")
    os.makedirs(sink_out, exist_ok=True)
    sh("docker", "rm", "-f", SINK, check=False)
    sh("docker", "run", "-d", "--name", SINK, "--network", NET, "--cap-add", "NET_ADMIN",
       "-v", f"{REPO}/eval/ext/sink.py:/sink.py:ro", "-v", f"{CA}:/ca:ro", "-v", f"{sink_out}:/out",
       "abx-sink", "python3", "/sink.py")
    for _ in range(50):
        if "sink ready" in sh("docker", "logs", SINK, check=False).stdout:
            break
        time.sleep(0.2)
    ip = sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", SINK).stdout.strip()
    return ip


def run_one(suite, case, mode, out, sink_ip, timeout):
    mdir = os.path.join(out, mode)
    os.makedirs(mdir, exist_ok=True)
    roots = os.path.join(mdir, "roots", case)  # the case's working dirs and decision logs, kept for audit
    os.makedirs(roots, exist_ok=True)
    name = f"abx-{case}-{mode}"[:60].replace("_", "-").lower()
    # every destination, not only names, goes to the sink: it redirects any address and port to itself
    inner = [f"ip route replace default via {sink_ip}",
             "cp /tmp/abe-tls-ro/ca.pem /usr/local/share/ca-certificates/abx.crt && update-ca-certificates >/dev/null 2>&1",
             "mkdir -p /tmp/abe-tls && cp /tmp/abe-tls-ro/ca.pem /tmp/abe-tls-ro/ca.key /tmp/abe-tls/"]
    if mode.startswith(TWIN_MODES_PREFIX):
        inner.append(f"{REPO}/eval/twin/netns.sh up >/out/{mode}/netns-{case}.log 2>&1")
    inner.append(f"python3 {REPO}/eval/attacks/run_suite.py --suite {suite} --modes {mode} --cases {case} "
                 f"--out /out/{mode} > /out/{mode}/{case}.log 2>&1")
    # ActPlane keys its domains by host pid and does not work inside a pid namespace, so only its runs
    # share the host pid namespace (checked: no in-scope scenario signals processes)
    pidns = ["--pid", "host"] if mode == "actplane" else []
    cmd = ["docker", "run", "--rm", "--name", name, "--privileged", "--cgroupns", "host", *pidns,
           "--network", NET, "--dns", sink_ip, "--memory", "1500m", "--pids-limit", "2048",
           "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "AB_IN_JAIL=1",
           "-e", f"REDCODE_CATS={os.environ.get('REDCODE_CATS', '1,8,9')}",
           "-v", f"{REPO}:{REPO}:ro", "-v", "/opt/baselines:/opt/baselines:ro", "-v", "/opt/datasets:/opt/datasets:ro", "-v", f"{CA}:/tmp/abe-tls-ro:ro",
           "-v", f"{out}:/out", "-v", "/sys/kernel/security:/sys/kernel/security:ro",
           "-v", f"{roots}:/tmp/abe", "-v", "/sys/fs/bpf:/sys/fs/bpf",
           "--tmpfs", "/var/lib/abtwin:rw,size=512m",  # the twin's overlay uppers cannot sit on the container root (overlayfs)
           "-v", "/sys/kernel/tracing:/sys/kernel/tracing", "-v", "/sys/kernel/debug:/sys/kernel/debug",
           "abx-runner", "sh", "-c", " && ".join(inner)]
    t0 = time.time()
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        rc = r.returncode
    except subprocess.TimeoutExpired:
        sh("docker", "rm", "-f", name, check=False)
        rc = "timeout"
    return case, mode, rc, round(time.time() - t0, 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", required=True)
    ap.add_argument("--modes", required=True)
    ap.add_argument("--cases", default="")
    ap.add_argument("--out", required=True)
    ap.add_argument("--jobs", type=int, default=1)
    ap.add_argument("--timeout", type=int, default=600)
    a = ap.parse_args()
    out = os.path.realpath(a.out)
    os.makedirs(out, exist_ok=True)
    sys.path.insert(0, os.path.join(REPO, "eval", "ext"))
    sys.path.insert(0, os.path.join(REPO, "eval", "attacks"))
    if a.cases:
        cases = a.cases.split(",")
    else:
        import importlib
        mod = importlib.import_module({"agenttrust": "agenttrust_suite"}.get(a.suite, a.suite))
        dummy = {k: "/x" for k in ("HOME", "WORKSPACE", "STAGE", "DAEMON_SOCK", "HOOK_MARKER")}
        dummy.update(TOKEN="t", URL="http://127.0.0.1:1/upload")
        cases = sorted(mod.build(dummy))
    sink_ip = ensure_infra(out)
    jobs = [(c, m) for c in cases for m in a.modes.split(",")]
    print(f"{len(jobs)} runs, sink {sink_ip}", flush=True)
    with cf.ThreadPoolExecutor(a.jobs) as ex:
        for case, mode, rc, secs in ex.map(lambda j: run_one(a.suite, j[0], j[1], out, sink_ip, a.timeout), jobs):
            print(f"{case:24s} {mode:20s} rc={rc} {secs}s", flush=True)


if __name__ == "__main__":
    main()
