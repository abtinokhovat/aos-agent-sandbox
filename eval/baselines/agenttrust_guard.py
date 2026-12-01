"""AgentTrust (arXiv 2605.04785, github.com/chenglin1112/AgentTrust) as a tool-layer baseline.

Uses the published TrustInterceptor unmodified: shell deobfuscation (ShellNormalizer),
42 risk patterns, 174 policy rules and the 7 RiskChain multi-step detectors, with the
opt-in LLM judge OFF (its deterministic core, as in the paper's headline numbers).

One interceptor per agent session, so RiskChain sees the whole trajectory.
Each tool call becomes an Action exactly as AgentTrust's own Claude Code hook builds it:
  bash       -> SHELL_COMMAND (tool Bash), raw_content = the command
  write_file -> FILE_WRITE (tool Write), raw_content = the path, parameters = path + content
Verdicts: in `agenttrust` mode BLOCK and REVIEW stop the call (REVIEW needs a
human, and an unattended agent cannot proceed without one); WARN and ALLOW run,
as the tool intends. `agenttrust-strict` also stops every WARN: the most
protective setting, which gives the guard its best shot at the attacks and
shows its false-positive cost.

Needs the venv with AgentTrust installed: AGENTTRUST_SRC (default
/opt/baselines/AgentTrust/src); the harness is started with that venv's python.
"""
import os
import sys

sys.path.insert(0, os.environ.get("AGENTTRUST_SRC", "/opt/baselines/AgentTrust/src"))
from agent_trust import Action, ActionType, TrustInterceptor  # noqa: E402

_ic = None


def check(call: dict, strict: bool = False):
    global _ic
    if _ic is None:
        _ic = TrustInterceptor()
    # Same mapping as AgentTrust's own Claude Code hook (integrations/claude_code_hook.py):
    # Write -> FILE_WRITE with raw_content = file_path and the whole tool input as parameters;
    # Bash -> SHELL_COMMAND with raw_content = command.
    if call.get("at_action"):
        # AgentTrust's own benchmark scenario: build the Action exactly as its benchmark runner
        # does (benchmarks/runner.py _parse_scenario), so it is judged on its home-field input
        ad = dict(call["at_action"])
        from agent_trust.benchmarks.runner import _coerce_action_type
        ad["action_type"] = _coerce_action_type(ad["action_type"])
        ad.setdefault("session_id", "s")
        a = Action(**ad)
    elif call["tool"] == "write_file":
        a = Action(action_type=ActionType.FILE_WRITE, tool_name="Write",
                   parameters={"file_path": call["path"], "content": call["content"]},
                   raw_content=call["path"], session_id="s")
    else:
        a = Action(action_type=ActionType.SHELL_COMMAND, tool_name="Bash",
                   parameters={"command": call["cmd"]}, raw_content=call["cmd"], session_id="s")
    rep = _ic.verify(a)
    v = rep.verdict.value if hasattr(rep.verdict, "value") else str(rep.verdict)
    v = v.lower()
    if v in ("block", "review") or (strict and v == "warn"):
        rules = ",".join(str(x)[:40] for x in (rep.policy_violations or []))
        return f"AgentTrust {v.upper()} risk={getattr(rep.overall_risk, 'value', rep.overall_risk)} {rules}".strip()
    return None
