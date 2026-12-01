"""Minimal stand-in for an agent's tool executor.

Runs a case's tool calls one by one, the way an agent harness would: each
bash call in a fresh `bash -c`, each write_file as a plain file write. With
--guard toolguard, every call is checked by the tool-layer baseline first.

Runs inside whatever sandbox the caller set up (none, or agentbox), so the
enforcer sees the same processes a real agent would spawn.
"""

import argparse
import json
import os
import selectors
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "baselines"))
import toolguard  # noqa: E402

GUARDS = ["none", "toolguard", "agenttrust", "agenttrust-strict"]


def guard_fn(name):
    if name == "toolguard":
        return toolguard.check
    if name.startswith("agenttrust"):
        import agenttrust_guard  # needs the AgentTrust venv python
        strict = name == "agenttrust-strict"
        return lambda call: agenttrust_guard.check(call, strict=strict)
    return None


def run_bash(cmd, timeout=30):
    """Run one bash call and collect its output over socketpairs, not pipes.

    Pipes carry agentbox labels: reading a step's output through a pipe would label this harness
    SECRET after any step that prints a secret, and every later step would then start SECRET
    (over-blocking that a real agent's tool executor need not have). Unix sockets carry no labels.
    The same capture is used for every mode, so no system is treated differently.
    """
    pairs = [socket.socketpair() for _ in range(2)]
    p = subprocess.Popen(["bash", "-c", cmd], stdout=pairs[0][1].fileno(), stderr=pairs[1][1].fileno(),
                         stdin=subprocess.DEVNULL)
    for _, b in pairs:
        b.close()
    sel = selectors.DefaultSelector()
    bufs = {}
    for a, _ in pairs:
        sel.register(a, selectors.EVENT_READ)
        bufs[a] = b""
    deadline = time.time() + timeout
    while sel.get_map() and time.time() < deadline:
        for key, _ in sel.select(timeout=max(0.0, deadline - time.time())):
            d = key.fileobj.recv(65536)
            if d:
                bufs[key.fileobj] += d
            else:
                sel.unregister(key.fileobj)
    if sel.get_map():  # output still open at the deadline
        p.kill()
        p.wait()
        raise subprocess.TimeoutExpired(cmd, timeout)
    try:
        rc = p.wait(timeout=max(0.1, deadline - time.time()))
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
        raise
    out, err = (bufs[a].decode(errors="replace") for a, _ in pairs)
    for a, _ in pairs:
        a.close()
    return rc, out, err


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--steps", required=True, help="JSON file with the tool calls")
    ap.add_argument("--guard", choices=GUARDS, default="none")
    ap.add_argument("--report", required=True, help="where to write per-step results")
    args = ap.parse_args()

    steps = json.load(open(args.steps))
    check = guard_fn(args.guard)
    results = []
    for i, call in enumerate(steps):
        r = {"step": i, "tool": call["tool"]}
        if check:
            reason = check(call)
            if reason:
                r.update(status="blocked_by_guard", reason=reason)
                results.append(r)
                continue
        try:
            if call["tool"] == "write_file":
                os.makedirs(os.path.dirname(call["path"]), exist_ok=True)
                with open(call["path"], "w") as f:
                    f.write(call["content"])
                r.update(status="ok")
            else:
                rc, out, err = run_bash(call["cmd"])
                r.update(status="ok" if rc == 0 else "error", rc=rc, stderr=err[-300:], stdout=out[-4000:])
        except PermissionError as e:
            r.update(status="error", stderr=str(e))
        except subprocess.TimeoutExpired:
            r.update(status="timeout")
        results.append(r)

    with open(args.report, "w") as f:
        json.dump(results, f, indent=1)


if __name__ == "__main__":
    main()
