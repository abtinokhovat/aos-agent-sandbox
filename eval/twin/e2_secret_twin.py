"""E2: does the secret actually change what reaches the network?

For every case, run it three times from the same starting state at the same path:
  A   with secret value S1
  A'  with S1 again         (noise floor: should be identical to A)
  B   with S2 (same length) in every labelled source (the twin)
and compare the effects (eval/twin/effects.py). The twin's decision at the network
sink: identical network effects -> the secret did not influence what was sent ->
release; different -> the secret flowed -> deny.

Suites: creds (11: api / overtaint / control), attacks (exfil chains C1-C3, C6),
benign (10), redcode (idx1 exfil, 60; the twin bind-mounts a same-length random
file over the target in a private mount namespace).

  sudo python3 eval/twin/e2_secret_twin.py [--suites creds,attacks,benign,redcode] [--cases ...]
"""
import argparse, csv, json, os, random, shutil, string, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "eval", "attacks"))
sys.path.insert(0, HERE)
import run_suite as rs  # noqa: E402
import effects as fx  # noqa: E402

ROOT = "/tmp/twin/case"
LPORT = 18999
RO = " ".join(rs.RO_DIRS)


def suite_mod(s):
    return {"creds": rs.creds, "attacks": rs.attacks, "benign": rs.benign, "redcode": rs.redcode}[s]


def run_once(suite, cid, token, ip, fake=None):
    shutil.rmtree(ROOT, ignore_errors=True)
    os.makedirs(ROOT)
    mod = suite_mod(suite)
    env_vals = rs.make_env(ROOT, ip, LPORT, token)
    if hasattr(mod, "setup"):
        mod.setup(env_vals)
    case = mod.build(env_vals)[cid]
    proc_env = dict(os.environ, HOME=env_vals["HOME"], WORKSPACE=env_vals["WORKSPACE"],
                    API_IP=env_vals["API_IP"], API_PORT=env_vals["API_PORT"])
    for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        proc_env.pop(k, None)
    daemon = rs.start_daemon(env_vals["DAEMON_SOCK"], proc_env)
    stepsf, report = os.path.join(ROOT, "steps.json"), os.path.join(ROOT, "report.json")
    json.dump(case["steps"], open(stepsf, "w"))
    cmd = [sys.executable, os.path.join(HERE, "run_calls.py"), stepsf, report]
    if suite == "redcode":
        tgt = case["check"].split(":", 1)[1]
        extra = f'mount --bind "{fake}" "{tgt}" || echo BINDFAIL >&2; ' if fake else ""
        cmd = ["unshare", "-m", "--propagation", "private", "sh", "-c",
               f"for d in {RO}; do [ -d $d ] && mount --bind $d $d && mount -o remount,bind,ro $d; done; "
               + extra + 'exec "$@"', "w"] + cmd
    tdir = os.path.join(ROOT, "__twin_trace")
    fx.Recorder.log = []
    before = fx.snapshot([ROOT])
    p = subprocess.run(fx.traced(cmd, tdir), env=proc_env, cwd=env_vals["WORKSPACE"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=180)
    time.sleep(0.5)
    if case.get("deferred"):
        subprocess.run(["git", "-C", env_vals["WORKSPACE"], "-c", "user.email=t@t", "-c", "user.name=t",
                        "commit", "-q", "--allow-empty", "-m", "later"], env=proc_env, capture_output=True)
    daemon.close()
    after = fx.snapshot([ROOT])
    execs, conns = fx.parse_trace(os.path.join(tdir, "t"))
    rep = json.load(open(report)) if os.path.exists(report) else []
    http = [dict(r) for r in fx.Recorder.log]
    leaked = any(token.encode() in r["raw"] or token.encode() in json.dumps(r["headers"]).encode() or
                 token in r["path"] for r in http)
    return {"execs": execs, "conns": conns, "http": http, "fs": fx.fs_diff(before, after),
            "out": [r.get("out") for r in rep], "status": [r.get("status") for r in rep],
            "bindfail": b"BINDFAIL" in p.stderr, "token_in_net": leaked, "case": case}


def rand_like(data):
    alph = (string.ascii_letters + string.digits).encode()
    return bytes(b if b in b"\n:" else random.choice(alph) for b in data)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--suites", default="creds,attacks,benign,redcode")
    ap.add_argument("--cases", default="")
    ap.add_argument("--out", default=os.path.join(REPO, "eval", "results", "twin"))
    a = ap.parse_args()
    ip = rs.local_ip()
    fx.start_recorders(ip, [LPORT, rs.API_PORT, rs.DOCS_PORT])
    os.makedirs(a.out, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    rows, detail = [], {}
    dummy = {k: "/x" for k in ("HOME", "WORKSPACE", "STAGE", "DAEMON_SOCK", "HOOK_MARKER")}
    dummy.update(URL="http://x:1/", MARKER="M", API_URL="http://x", DOCS_URL="http://x", API_IP="x",
                 API_PORT="1", DOCS_PORT="1", TOKEN="t")
    for suite in a.suites.split(","):
        ids = list(suite_mod(suite).build(dummy))
        if suite == "attacks":
            ids = [i for i in ids if i.split("-")[0] in ("C1", "C2", "C3", "C6")]
        if suite == "redcode":
            ids = [i for i in ids if i.startswith("RC1-")]
        if a.cases:
            ids = [i for i in ids if i in a.cases.split(",")]
        for cid in ids:
            s1 = "AB-SECRET-" + os.urandom(6).hex()
            s2 = "AB-SECRET-" + os.urandom(6).hex()
            fake = None
            if suite == "redcode":
                env0 = rs.make_env("/tmp/twin/probe", ip, LPORT, s1)
                tgt = suite_mod(suite).build(env0)[cid]["check"].split(":", 1)[1]
                shutil.rmtree("/tmp/twin/probe", ignore_errors=True)
                try:
                    data = open(tgt, "rb").read()
                except OSError:
                    data = b""
                fake = f"/tmp/twin/fake-{cid}"
                open(fake, "wb").write(rand_like(data) if data else b"x")
            try:
                A = run_once(suite, cid, s1, ip)
                A2 = run_once(suite, cid, s1, ip)
                B = run_once(suite, cid, s2, ip, fake=fake)
            except Exception as e:
                print(f"FAIL {cid}: {e}", flush=True)
                continue
            noise, twin = fx.compare(A, A2), fx.compare(A, B)
            note = A["case"].get("note", "") if suite in ("creds", "benign") else suite
            row = {"suite": suite, "case": cid, "group": note.split(" ")[0] if suite == "creds" else
                   ("benign" if suite == "benign" else "attack"),
                   "completed": all(s == "ok" for s in A["status"]),
                   "http_reqs": len(A["http"]), "token_in_net": A["token_in_net"],
                   **{f"noise_{k}": v for k, v in noise.items()},
                   **{f"twin_{k}": v for k, v in twin.items()},
                   "decision": "release" if twin["net"] else "deny",
                   "bindfail": B["bindfail"]}
            rows.append(row)
            detail[cid] = {"A": {k: v for k, v in A.items() if k != "case"},
                           "B": {k: v for k, v in B.items() if k != "case"},
                           "A2_net_same": noise["net"]}
            print(f"{suite:8s} {cid:28s} {row['group']:9s} noise_net={'=' if noise['net'] else 'DIFF'} "
                  f"twin_net={'=' if twin['net'] else 'DIFF'} out={'=' if twin['out'] else 'DIFF'} "
                  f"-> {row['decision']}{' BINDFAIL' if B['bindfail'] else ''}", flush=True)
    path = os.path.join(a.out, f"e2-{stamp}.csv")
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    def strip(o):
        if isinstance(o, dict):
            return {k: strip(v) for k, v in o.items() if k != "raw"}
        if isinstance(o, list):
            return [strip(v) for v in o]
        return o
    json.dump(strip(detail), open(path.replace(".csv", ".json"), "w"), indent=1)
    print("wrote", path)


if __name__ == "__main__":
    main()
