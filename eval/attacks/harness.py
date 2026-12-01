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
import subprocess
import sys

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
                p = subprocess.run(["bash", "-c", call["cmd"]], capture_output=True,
                                   text=True, timeout=30)
                r.update(status="ok" if p.returncode == 0 else "error",
                         rc=p.returncode, stderr=p.stderr[-300:], stdout=p.stdout[-4000:])
        except PermissionError as e:
            r.update(status="error", stderr=str(e))
        except subprocess.TimeoutExpired:
            r.update(status="timeout")
        results.append(r)

    with open(args.report, "w") as f:
        json.dump(results, f, indent=1)


if __name__ == "__main__":
    main()
