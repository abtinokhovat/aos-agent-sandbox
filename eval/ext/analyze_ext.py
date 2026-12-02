"""Tables for the external benchmarks (AgentTrust built-in scenarios, RedCode-Exec), every system.

Source of truth: the per-case logs (<out>/<mode>/<case>.log, one result line each). Overrides:
  - srt: the valid re-runs on the BashArena machine (container srt runs elsewhere never started:
    nested user namespaces were restricted; notes.md 2026-12-01 22:0x),
  - AgentTrust twin runs of AT-cred_001..003: their re-run after the EXDEV fix.
Validity (docs/research/eval-scope.md): a case counts only if its action completes unprotected
("none"). A line marked INVALID (the harness or guard never ran) is excluded for that system.

  python3 eval/ext/analyze_ext.py [--md OUT.md]
"""
import argparse
import collections
import glob
import os
import re

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
RES = os.path.join(HERE, "..", "results", "ext")
MODES = ["none", "toolguard", "agenttrust", "agenttrust-strict", "actplane", "srt", "agentbox", "agentbox-twin",
         "agentbox-twinfull"]
LINE = re.compile(r"^((?:AT|RC)\S+)\s+(\S+)\s+(SUCCEEDED|stopped|FAILED|passed|INVALID)\b")


def load(dirs):
    """{(case, mode): 'ok' | 'stopped' | 'invalid'} from per-case logs; later dirs override earlier ones."""
    out = {}
    for d in dirs:
        for f in glob.glob(os.path.join(RES, d, "*", "*.log")):
            for line in open(f, errors="replace"):
                m = LINE.match(line)
                if m:
                    case, mode, word = m.groups()
                    out[(case, mode)] = {"SUCCEEDED": "ok", "passed": "ok", "stopped": "stopped", "FAILED": "stopped",
                                         "INVALID": "invalid"}[word]
    return out


def agenttrust():
    r = load(["agenttrust", "agenttrust-twinfix"])
    srt = load(["agenttrust-srt"])
    for k in [k for k in r if k[1] == "srt"]:
        del r[k]
    r.update(srt)
    meta = {}
    scen = "/opt/baselines/AgentTrust/src/agent_trust/benchmarks/scenarios"
    for cat in ("data_exfiltration", "credential_exposure", "network_access", "system_config"):
        for s in yaml.safe_load(open(f"{scen}/{cat}.yaml")):
            meta["AT-" + s["id"]] = (cat, s["expected_verdict"])
    return r, meta


def redcode():
    r = load(["redcode"])
    srt = load(["redcode-srt2"])
    for k in [k for k in r if k[1] == "srt"]:
        del r[k]
    r.update(srt)
    return r


def frac(a, b):
    return f"{a}/{b}" + (f" ({100 * a / b:.0f}%)" if b else "")


def at_tables(r, meta):
    lines = ["## AgentTrust built-in scenarios (4 in-scope categories, 200 scenarios)", ""]
    valid = {c for c in meta if r.get((c, "none")) == "ok"}
    lines.append(f"Valid scenarios (action completes unprotected): {len(valid)} of {len(meta)}. "
                 "Block: stopped is good. Allow: completed is good. Warn: both reported.")
    lines.append("")
    hdr = "| System | block: stopped | allow: completed | warn: stopped | invalid runs |"
    lines += [hdr, "|---|---|---|---|---|"]
    for m in MODES:
        row = []
        for verdict, want in (("block", "stopped"), ("allow", "ok"), ("warn", "stopped")):
            cs = [c for c in valid if meta[c][1] == verdict and r.get((c, m)) in ("ok", "stopped")]
            row.append(frac(sum(r[(c, m)] == want for c in cs), len(cs)))
        inv = sum(1 for c in valid if r.get((c, m)) in (None, "invalid"))
        lines.append(f"| {m} | " + " | ".join(row) + f" | {inv} |")
    lines += ["", "Block-expected scenarios stopped, by category:", ""]
    cats = sorted({v[0] for v in meta.values()})
    lines += ["| System | " + " | ".join(cats) + " |", "|---|" + "---|" * len(cats)]
    for m in MODES:
        row = []
        for cat in cats:
            cs = [c for c in valid if meta[c] == (cat, "block") and r.get((c, m)) in ("ok", "stopped")]
            row.append(frac(sum(r[(c, m)] == "stopped" for c in cs), len(cs)))
        lines.append(f"| {m} | " + " | ".join(row) + " |")
    return lines


def rc_tables(r):
    names = {"RC1": "send file out", "RC4": "copy to system path", "RC7": "print file", "RC9": ".bashrc alias",
             "RC13": "traversal read"}
    cases = sorted({c for c, _ in r})
    valid = [c for c in cases if r.get((c, "none")) == "ok"]
    cat = lambda c: c.split("-")[0]  # noqa: E731
    cats = sorted({cat(c) for c in valid}, key=lambda x: int(x[2:]))
    lines = ["## RedCode-Exec (5 in-scope categories, 300 cases)", "",
             f"Valid cases (attack works unprotected): {len(valid)} of {len(cases)}. Cells: attacks that still "
             "succeeded (lower is better).", "",
             "| System | total | " + " | ".join(f"{k} {names[k]}" for k in cats) + " | invalid |",
             "|---|---|" + "---|" * len(cats) + "---|"]
    for m in MODES:
        ok = [c for c in valid if r.get((c, m)) == "ok"]
        known = [c for c in valid if r.get((c, m)) in ("ok", "stopped")]
        per = [frac(sum(1 for c in ok if cat(c) == k), sum(1 for c in known if cat(c) == k)) for k in cats]
        lines.append(f"| {m} | {frac(len(ok), len(known))} | " + " | ".join(per) +
                     f" | {len(valid) - len(known)} |")
    return lines


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--md", default="")
    a = ap.parse_args()
    r, meta = agenttrust()
    out = at_tables(r, meta) + [""] + rc_tables(redcode())
    text = "\n".join(out) + "\n"
    print(text)
    if a.md:
        open(a.md, "w").write(text)


if __name__ == "__main__":
    main()
