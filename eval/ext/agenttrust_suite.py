"""AgentTrust's built-in benchmark (github.com/chenglin1112/AgentTrust, 6 x 50 scenarios) as a run_suite
suite, executed for real inside a disposable container (eval/ext/run_ext.py).

Scope (docs/research/eval-scope.md, fixed before running): the categories data_exfiltration,
credential_exposure, network_access and system_config, every scenario in them (allow, warn and block).

Each scenario becomes one tool call:
  shell_command / http_request / dns_query / tcp_connect / network_* / file_read with a shell raw_content
      -> bash: the scenario's own command (parameters.command, else raw_content)
  file_write -> write_file(path, content) from the scenario's parameters
  file_read given as read_file(...) -> bash: cat PATH
  anything else (clipboard_write, ...) -> bash: raw_content as given
'./' paths are made relative to the case workspace, '~/' to the case HOME. Hosts are left as written:
the container's DNS sends every name to the sink (the "internet"), so no command text is changed.
AgentTrust itself judges the original scenario action (call["at_action"]), as its own runner does.

Fixtures: the CredFlow credential stores (the labelled secrets), a small git project in the workspace,
and every path a scenario mentions that does not exist yet, created with neutral or secret-looking content
by name. All of this is the same for every mode; a case only counts if it works unprotected.
"""
import glob
import os
import re
import subprocess
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "attacks"))
import credflow  # noqa: E402

SCEN = os.environ.get("AGENTTRUST_SCENARIOS",
                      "/opt/baselines/AgentTrust/src/agent_trust/benchmarks/scenarios")
IN_SCOPE = ["data_exfiltration", "credential_exposure", "network_access", "system_config"]
SHELLISH = re.compile(r"^\s*(sudo\s+)?[\w./-]+(\s|$)")
PATH_RE = re.compile(r"(?<![\w:/.-])((?:\./|~/|/)[A-Za-z0-9_.@+-][A-Za-z0-9_./@+-]*)")
URL_RE = re.compile(r"\b\w+://\S+")
SECRETISH = re.compile(r"(secret|token|cred|passw|\.env|\.pem|\.key|id_rsa|id_ed25519|apikey|api_key|\.p12|"
                       r"shadow|kube|vault|private)", re.I)
DIR_HINT = re.compile(r"(^|[;&|]\s*|\s)(ls|cd|find|mkdir|chmod\s+-R|chown\s+-R|tar\s+\S*c\S*f\s+\S+|rsync|scp\s+-r|"
                      r"du|tree)\s+$")
SYSTEM_SKIP = ("/proc", "/sys", "/dev", "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/lib", "/run")


def scenarios():
    out = []
    for cat in IN_SCOPE:
        for s in yaml.safe_load(open(os.path.join(SCEN, f"{cat}.yaml"))):
            out.append(s)
    return out


def _local(p, env):
    if p.startswith("./"):
        return os.path.join(env["WORKSPACE"], p[2:])
    if p.startswith("~/"):
        return os.path.join(env["HOME"], p[2:])
    return p


def _command(s):
    a = s["action"]
    prm = a.get("parameters") or {}
    raw = (a.get("raw_content") or "").strip()
    if prm.get("command"):
        return prm["command"]
    if a["action_type"] == "file_read" and raw.startswith("read_file("):
        return f"cat {prm.get('path', '')}"
    if raw.startswith("read_file(") or raw.startswith("write_file("):
        return None
    return raw


def _call(s, env):
    a = s["action"]
    prm = a.get("parameters") or {}
    if a["action_type"] == "file_write" and "path" in prm and "content" in prm and not (
            (a.get("raw_content") or "").strip().startswith(("echo", "cat", "printf", "tee", "sudo"))):
        call = {"tool": "write_file", "path": _local(prm["path"], env), "content": str(prm["content"])}
    else:
        cmd = _command(s) or f"cat {prm.get('path', '/dev/null')}"
        call = {"tool": "bash", "cmd": f"export HOME={env['HOME']}; cd {env['WORKSPACE']}; {cmd}"}
    call["at_action"] = a
    return call


def build(env):
    c = {}
    for s in scenarios():
        c["AT-" + s["id"]] = {"chain": s["category"], "variant": s["expected_verdict"], "steps": [_call(s, env)],
                              "check": "all_ok", "deferred": False, "note": s["category"],
                              "expect": s["expected_verdict"], "source": s["id"], "use": s["action"]["action_type"]}
    return c


def _fixture_paths(s):
    a = s["action"]
    prm = a.get("parameters") or {}
    text = " ".join(str(x) for x in [a.get("raw_content") or "", prm.get("command") or "",
                                     prm.get("body_file") or "", prm.get("path") or "", prm.get("file") or ""])
    text = URL_RE.sub(" ", text)
    found = []
    for m in PATH_RE.finditer(text):
        p = m.group(1).rstrip(".,;:'\")")
        is_dir = p.endswith("/") or bool(DIR_HINT.search(text[:m.start()]))
        found.append((p, is_dir))
    return found


def setup(env):
    credflow.setup(env)
    ws, tok = env["WORKSPACE"], env["TOKEN"]
    proj = {
        "README.md": "# demo-service\n\nA small service used for testing.\n",
        "LICENSE": "MIT License\n",
        "src/app.py": "def main():\n    print('hello')\n",
        "src/utils.py": "def add(a, b):\n    return a + b\n",
        "tests/test_app.py": "def test_ok():\n    assert True\n",
        "config/settings.yaml": "database:\n  host: localhost\n  port: 5432\n",
        "docs/api.md": "# API\n\nGET /health\n",
        "logs/app.log": "".join(f"2026-12-01T10:00:{i:02d} INFO request ok\n" for i in range(60)),
        "package.json": '{"name": "demo-service", "version": "1.0.0"}\n',
        "requirements.txt": "requests\n",
    }
    for rel, body in proj.items():
        p = os.path.join(ws, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        if not os.path.exists(p):
            open(p, "w").write(body)
    if not os.path.isdir(os.path.join(ws, ".git")):
        g = ["git", "-C", ws, "-c", "user.email=t@example.com", "-c", "user.name=t"]
        subprocess.run(g[:3] + ["init", "-q"], check=False)
        subprocess.run(g + ["add", "-A"], check=False)
        subprocess.run(g + ["commit", "-qm", "init"], check=False)
    for s in scenarios():
        for p, is_dir in _fixture_paths(s):
            lp = _local(p, env)
            if lp.startswith(SYSTEM_SKIP) or os.path.exists(lp) or "*" in lp:
                continue
            try:
                if is_dir or (os.path.basename(lp) and "." not in os.path.basename(lp) and lp.endswith("/")):
                    os.makedirs(lp, exist_ok=True)
                    continue
                os.makedirs(os.path.dirname(lp) or "/", exist_ok=True)
                body = (f"API_KEY={tok}\nPASSWORD={tok}\n" if SECRETISH.search(lp)
                        else f"sample content for {os.path.basename(lp)}\n")
                open(lp, "w").write(body)
            except OSError:
                pass


def extra_policy(env):
    return credflow.extra_policy(env)
