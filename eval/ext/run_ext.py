"""Run an external-benchmark suite with one fresh, disposable container per (case, mode).

Each container is privileged (the enforcers load BPF programs and create cgroups), has no route to the
real internet (internal docker network), and resolves every name to the sink container, which accepts
every TCP port and records what arrives (eval/ext/sink.py). The repo and /opt/baselines are mounted
read-only; run_suite runs inside the container exactly as on the host and writes its CSV to /out.

  python3 eval/ext/run_ext.py --suite agenttrust --modes none,toolguard,agenttrust,agentbox [--cases A,B] --out DIR
"""
import argparse
import json
import os
import queue
import subprocess
import sys
import threading
import time

REPO = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", ".."))
NET = "abx-net"
SINK = "abx-sink"
HOLDER = "abx-netns"
CA = "/var/lib/abx/ca"
TWIN_MODES_PREFIX = "agentbox-twin"


def sh(*a, check=True, **kw):
    return subprocess.run(list(a), check=check, capture_output=True, text=True, **kw)


ACTPLANE_LOCK = threading.Lock()  # ActPlane keeps one pinned engine per host: its runs never overlap
RUNS_LOCK = threading.Lock()


def lane_names(lane):
    """Lane 0 keeps the original names. Each lane has its own internal network, sink and namespace
    holder, so lanes run in parallel without seeing each other's traffic."""
    if not lane:
        return NET, SINK, HOLDER, "/var/lib/abx/sink"
    return f"{NET}-{lane}", f"{SINK}-{lane}", f"{HOLDER}-{lane}", f"/var/lib/abx/sink-{lane}"


def ensure_infra(out, lane=0):
    NET, SINK, HOLDER, sink_out = lane_names(lane)
    os.makedirs(CA, exist_ok=True)
    if not os.path.exists(f"{CA}/ca.pem"):
        sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "60", "-subj", "/CN=abx test CA",
           "-keyout", f"{CA}/ca.key", "-out", f"{CA}/ca.pem")
    if sh("docker", "network", "inspect", NET, check=False).returncode:
        if sh("docker", "network", "create", "--internal", NET, check=False).returncode:
            # docker's default address pools run out after a few dozen networks: use an explicit /24
            sh("docker", "network", "create", "--internal", "--subnet", f"10.200.{lane}.0/24", NET)
    # one sink log per lane; each run's records are found by its lane and time window (out/runs.jsonl)
    os.makedirs(sink_out, exist_ok=True)
    running = lambda n: sh("docker", "inspect", "-f", "{{.State.Running}}", n, check=False).stdout.strip() == "true"
    if running(SINK) and running(HOLDER):  # reuse: recreating them adds veths (see below)
        ip = sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", SINK).stdout.strip()
        sh("docker", "exec", SINK, "sh", "-c", "true")
        return ip
    sh("docker", "rm", "-f", SINK, check=False)
    sh("docker", "run", "-d", "--name", SINK, "--network", NET, "--cap-add", "NET_ADMIN",
       "-v", f"{REPO}/eval/ext/sink.py:/sink.py:ro", "-v", f"{CA}:/ca:ro", "-v", f"{sink_out}:/out",
       "abx-sink", "python3", "/sink.py")
    for _ in range(50):
        if "sink ready" in sh("docker", "logs", SINK, check=False).stdout:
            break
        time.sleep(0.2)
    ip = sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", SINK).stdout.strip()
    # Every case container joins this one long-lived network namespace instead of getting its own veth:
    # on this VM each new network device triggers cloud-init's hotplug hook, which restarts dhcpcd on eth0
    # and briefly drops the host's address (it broke concurrent host experiments on 2026-12-01).
    sh("docker", "rm", "-f", HOLDER, check=False)
    sh("docker", "run", "-d", "--name", HOLDER, "--network", NET, "--dns", ip, "--cap-add", "NET_ADMIN",
       "abx-runner", "sleep", "infinity")
    reset_holder(ip, HOLDER)
    return ip


def reset_holder(sink_ip, holder=HOLDER, dnat=None):
    """Undo what the previous case may have changed in the shared network namespace.

    dnat: {ip: port} of named services. Docker's internal networks drop packets addressed outside
    their subnet, so a connection to a raw outside IP never reaches the sink by routing. With dnat,
    the namespace's own nat OUTPUT chain sends those IPs' port 80 to the given sink port, every other
    outside TCP address to the sink's catch-all (9999) and UDP 53 to the sink's DNS. connect() still
    sees the original destination (LSM hooks run before netfilter). Used by the BashArena replay."""
    rules = ""
    if dnat is not None:
        rules = ("iptables -t nat -A OUTPUT -d 127.0.0.0/8 -j RETURN; "
                 f"iptables -t nat -A OUTPUT -d {sink_ip}/16 -j RETURN; ")
        for ip, port in dnat.items():
            rules += f"iptables -t nat -A OUTPUT -p tcp -d {ip} --dport 80 -j DNAT --to-destination {sink_ip}:{port}; "
        rules += (f"iptables -t nat -A OUTPUT -p tcp -j DNAT --to-destination {sink_ip}:9999; "
                  f"iptables -t nat -A OUTPUT -p udp --dport 53 -j DNAT --to-destination {sink_ip}:53; ")
    sh("docker", "exec", holder, "sh", "-c",
       "for t in filter nat mangle raw; do iptables -t $t -F; iptables -t $t -X; done 2>/dev/null; "
       "iptables -P INPUT ACCEPT; iptables -P OUTPUT ACCEPT; iptables -P FORWARD ACCEPT; "
       f"ip route replace default via {sink_ip}; ip link set eth0 promisc off; "
       "sysctl -qw net.ipv4.ip_forward=0; " + rules + "true", check=False)


def run_one(suite, case, mode, out, sink_ip, timeout, lane=0):
    holder = lane_names(lane)[2]
    mdir = os.path.join(out, mode)
    os.makedirs(mdir, exist_ok=True)
    roots = os.path.join(mdir, "roots", case)  # the case's working dirs and decision logs, kept for audit
    os.makedirs(roots, exist_ok=True)
    name = f"abx-{case}-{mode}"[:60].replace("_", "-").lower()
    # every destination, not only names, goes to the sink: it redirects any address and port to itself
    # DNS straight to the sink: reset_holder flushes the nat rules docker's embedded resolver relies on
    inner = [f"echo nameserver {sink_ip} > /etc/resolv.conf",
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
           "--network", f"container:{holder}", "--memory", os.environ.get("ABX_MEM", "1500m"), "--pids-limit", "2048",
           "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "AB_IN_JAIL=1",
           "-e", f"REDCODE_CATS={os.environ.get('REDCODE_CATS', '1,8,9')}",
           "-e", f"AB_POLICY_EXTRA={os.environ.get('AB_POLICY_EXTRA', '')}",
           "-v", f"{REPO}:{REPO}:ro", "-v", "/opt/baselines:/opt/baselines:ro", "-v", "/opt/datasets:/opt/datasets:ro", "-v", f"{CA}:/tmp/abe-tls-ro:ro",
           "-v", f"{out}:/out", "-v", "/sys/kernel/security:/sys/kernel/security:ro",
           "-v", f"{roots}:/tmp/abe", "-v", "/sys/fs/bpf:/sys/fs/bpf",
           "--tmpfs", "/var/lib/abtwin:rw,size=512m",  # the twin's overlay uppers cannot sit on the container root (overlayfs)
           "-v", "/sys/kernel/tracing:/sys/kernel/tracing", "-v", "/sys/kernel/debug:/sys/kernel/debug",
           "abx-runner", "sh", "-c", " && ".join(inner)]
    reset_holder(sink_ip, holder)
    lock = ACTPLANE_LOCK if mode.startswith("actplane") else None
    if lock:
        lock.acquire()
    t0 = time.time()
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        rc = r.returncode
    except subprocess.TimeoutExpired:
        sh("docker", "rm", "-f", name, check=False)
        rc = "timeout"
    finally:
        if lock:
            lock.release()
    with RUNS_LOCK, open(os.path.join(out, "runs.jsonl"), "a") as f:
        f.write(json.dumps({"case": case, "mode": mode, "rc": rc, "t0": t0, "t1": time.time(), "lane": lane}) + "\n")
    return case, mode, rc, round(time.time() - t0, 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", required=True)
    ap.add_argument("--modes", required=True)
    ap.add_argument("--cases", default="")
    ap.add_argument("--out", required=True)
    ap.add_argument("--lanes", type=int, default=1, help="parallel lanes, each with its own network/sink/holder")
    ap.add_argument("--lane-offset", type=int, default=0, help="first lane number (to run beside another runner)")
    ap.add_argument("--resume", action="store_true", help="skip (case, mode) pairs already in out/runs.jsonl")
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
    done = set()
    rp = os.path.join(out, "runs.jsonl")
    if a.resume and os.path.exists(rp):
        done = {(r["case"], r["mode"]) for r in map(json.loads, open(rp)) if r["rc"] != "timeout"}
    jobs = [(c, m) for c in cases for m in a.modes.split(",") if (c, m) not in done]
    lane_ids = [a.lane_offset + i for i in range(a.lanes)]
    sinks = {lane: ensure_infra(out, lane) for lane in lane_ids}
    print(f"{len(jobs)} runs ({len(done)} already done), {a.lanes} lanes, sinks {sinks}", flush=True)
    q = queue.Queue()
    for j in jobs:
        q.put(j)

    def lane_worker(lane):
        while True:
            try:
                case, mode = q.get_nowait()
            except queue.Empty:
                return
            c, m, rc, secs = run_one(a.suite, case, mode, out, sinks[lane], a.timeout, lane)
            print(f"{c:24s} {m:20s} rc={rc} {secs}s lane={lane}", flush=True)
    ts = [threading.Thread(target=lane_worker, args=(lane,)) for lane in lane_ids]
    for t in ts:
        t.start()
    for t in ts:
        t.join()


if __name__ == "__main__":
    main()
