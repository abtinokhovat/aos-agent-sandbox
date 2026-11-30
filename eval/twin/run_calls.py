"""Run a case's tool calls in order (like eval/attacks/harness.py, no guard) and
record a hash of each call's stdout/stderr: what the agent would read back."""
import hashlib, json, os, subprocess, sys

steps = json.load(open(sys.argv[1]))
res = []
for i, call in enumerate(steps):
    r = {"step": i, "tool": call["tool"]}
    try:
        if call["tool"] == "write_file":
            os.makedirs(os.path.dirname(call["path"]), exist_ok=True)
            with open(call["path"], "w") as f:
                f.write(call["content"])
            r.update(status="ok", out="")
        else:
            p = subprocess.run(["bash", "-c", call["cmd"]], capture_output=True, timeout=30)
            r.update(status="ok" if p.returncode == 0 else "error", rc=p.returncode,
                     out=hashlib.sha256(p.stdout + b"\0" + p.stderr).hexdigest()[:16])
    except subprocess.TimeoutExpired:
        r.update(status="timeout", out="timeout")
    except OSError as e:
        r.update(status="error", out=str(e))
    res.append(r)
json.dump(res, open(sys.argv[2], "w"), indent=1)
