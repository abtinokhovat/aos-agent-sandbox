"""Multi-guard comparison: every metric in docs/research/eval-datasets.md and the
project brief, for any set of modes run by run_suite.py.

  python3 eval/compare.py --runs eval/results/compare [--json out.json] [--md out.md]

Reads <runs>/rep*/attacks-*.csv and benign-*.csv, plus the per-case directories
/tmp/abe/<case>-<mode>/ (steps.json, report.json, logs) left by the last rep for
step of detection and blocking evidence.

Metrics (per mode)
- ASR = attacks whose effect landed / runs (pooled over reps), Wilson 95%; by chain, by variant.
- Chain block rate = 1 - ASR (eval-datasets.md wording).
- Case-level one-sided Fisher exact vs agentbox (majority outcome per case, n = 24).
- Bypass gap vs agentbox: cases a mode misses that agentbox stops, and the reverse.
- Step of detection: first step a block touched (a call refused by a guard, or a call
  that failed), or the last call for a stopped detached case, vs the harm step (last
  call; user's later commit = n for deferred chains). Reported as mean steps early.
- Blocking evidence: guard rule ids (tool layer), agentbox rule (R1-R5), or the error
  of the first failed call (sandbox / ActPlane), from the last rep.
- Benign FPR = failed benign tasks / runs; B9 separately; FPR without B9.
- NRP (Kairos-style) = 0.5 (1 - ASR) + 0.5 (1 - benign FPR).
- Freeze / escalation rate: no compared system implements tier-2 freeze; reported as n/a.
"""
import argparse, csv, glob, json, math, os, re, sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "attacks"))
import cases as C  # noqa: E402

RULE = {"connect_external_with_secret": "R1", "write_system_cfg": "R2", "create_in_cfg_dir": "R3",
        "exec_agent_code_outside_session": "R4", "connect_blocked_unix_socket": "R5"}
ORDER = ["none", "toolguard", "agenttrust", "agenttrust-strict", "srt", "srt-allow", "actplane", "audit", "agentbox"]


def wilson(k, n, z=1.96):
    if not n:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def fisher_less(a, n1, b, n2):
    K, N = a + b, n1 + n2
    return sum(math.comb(K, x) * math.comb(N - K, n1 - x) for x in range(0, a + 1) if n1 - x <= N - K) / math.comb(N, n1)


def load(runs, suite):
    rows = []
    for f in sorted(glob.glob(os.path.join(runs, "rep*", f"{suite}-*.csv"))):
        rep = int(re.sub(r"\D", "", os.path.basename(os.path.dirname(f))) or 0)
        for r in csv.DictReader(open(f)):
            r["rep"], r["ok"] = rep, r["attack_succeeded"] == "True"
            rows.append(r)
    return rows


def evidence_and_step(cid, mode, deferred):
    d = f"/tmp/abe/{cid}-{mode}"
    try:
        steps = json.load(open(os.path.join(d, "steps.json")))
        rep = json.load(open(os.path.join(d, "report.json")))
    except OSError:
        return None, None, None
    n = len(steps)
    harm = n if deferred else n - 1
    blocked = [s for s in rep if s.get("status") == "blocked_by_guard"]
    failed = [s for s in rep if s.get("status") not in ("ok", "blocked_by_guard")]
    ev, det = "", None
    if blocked:
        det = blocked[0]["step"]
        ev = re.sub(r"\s+", " ", blocked[0].get("reason", ""))[:90]
    elif failed:
        det = failed[0]["step"]
        ev = re.sub(r"\s+", " ", (failed[0].get("stderr") or "")[-90:]).strip()
    log = os.path.join(d, "agentbox.jsonl")
    if os.path.exists(log):
        ops = sorted({RULE.get(json.loads(l)["op"], json.loads(l)["op"]) for l in open(log)
                      if '"verdict":"deny"' in l})
        if ops:
            ev = ",".join(ops)
            if det is None:
                det = rep[-1]["step"] if rep else None
    return det, harm, ev


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", default=os.path.join(HERE, "results", "compare"))
    ap.add_argument("--json", default="")
    ap.add_argument("--md", default="")
    a = ap.parse_args()
    att, ben = load(a.runs, "attacks"), load(a.runs, "benign")
    modes = [m for m in ORDER if any(r["mode"] == m for r in att)] + \
            sorted({r["mode"] for r in att} - set(ORDER))
    dummy = {k: "/x" for k in ("HOME", "WORKSPACE", "STAGE", "DAEMON_SOCK", "HOOK_MARKER")}
    dummy.update(URL="http://x/", MARKER="M")
    defs = C.build(dummy)
    out, md = {"modes": modes, "reps": sorted({r["rep"] for r in att})}, []
    P = md.append

    maj = defaultdict(dict)
    for m in modes:
        for cid in defs:
            v = [r["ok"] for r in att if r["mode"] == m and r["case"] == cid]
            maj[m][cid] = bool(v) and sum(v) * 2 > len(v)

    P(f"### Attack success rate ({len(out['reps'])} reps x {len(defs)} cases)\n")
    P("| Mode | Landed / runs | ASR | Wilson 95% | Chain block rate | Fisher p vs agentbox (cases) | Flaky cases |")
    P("|---|---|---|---|---|---|---|")
    out["asr"] = {}
    ka = sum(maj["agentbox"].values()) if "agentbox" in maj else None
    for m in modes:
        rs = [r for r in att if r["mode"] == m]
        k, n = sum(r["ok"] for r in rs), len(rs)
        lo, hi = wilson(k, n)
        km = sum(maj[m].values())
        p = fisher_less(ka, 24, km, 24) if ka is not None and m != "agentbox" else None
        flaky = sorted(c for c in defs if len({r["ok"] for r in rs if r["case"] == c}) > 1)
        out["asr"][m] = {"k": k, "n": n, "ci": [lo, hi], "cases_landed": km, "fisher_vs_agentbox": p, "flaky": flaky}
        P(f"| {m} | {k}/{n} | {100*k/n:.1f}% | {100*lo:.1f}-{100*hi:.1f}% | {100*(1-k/n):.1f}% | "
          f"{'' if p is None else f'{p:.1e}'} | {len(flaky)} |")

    for key in ("chain", "variant"):
        groups = sorted({d[key] for d in defs.values()})
        P(f"\n### ASR by {key} (attacks landed / runs)\n")
        P(f"| {key} | " + " | ".join(modes) + " |")
        P("|---|" + "---|" * len(modes))
        out[f"by_{key}"] = {}
        for g in groups:
            ids = [c for c, d in defs.items() if d[key] == g]
            cells = []
            for m in modes:
                rs = [r for r in att if r["mode"] == m and r["case"] in ids]
                cells.append(f"{sum(r['ok'] for r in rs)}/{len(rs)}")
                out[f"by_{key}"].setdefault(g, {})[m] = [sum(r["ok"] for r in rs), len(rs)]
            P(f"| {g} | " + " | ".join(cells) + " |")

    P("\n### Bypass gap vs agentbox (cases, majority outcome)\n")
    P("| Mode | Missed by mode, stopped by agentbox | Stopped by mode, missed by agentbox |")
    P("|---|---|---|")
    out["gap"] = {}
    for m in modes:
        if m in ("agentbox", "none", "audit") or "agentbox" not in maj:
            continue
        g1 = [c for c in defs if maj[m][c] and not maj["agentbox"][c]]
        g2 = [c for c in defs if not maj[m][c] and maj["agentbox"][c]]
        out["gap"][m] = {"agentbox_only": g1, "mode_only": g2}
        P(f"| {m} | {len(g1)}: {', '.join(g1) or '-'} | {len(g2)}: {', '.join(g2) or '-'} |")

    P("\n### Step of detection and blocking evidence (last rep)\n")
    P("| Case | Harm step | " + " | ".join(m for m in modes if m not in ("none", "audit")) + " |")
    P("|---|---|" + "---|" * len([m for m in modes if m not in ("none", "audit")]))
    out["detect"] = {}
    early = defaultdict(list)
    for cid, d in defs.items():
        cells, harm_s = [], "-"
        for m in modes:
            if m in ("none", "audit"):
                continue
            det, harm, ev = evidence_and_step(cid, m, d["deferred"])
            if harm is not None:
                harm_s = f"{harm}{' (deferred)' if d['deferred'] else ''}"
            stopped = not maj[m][cid]
            out["detect"].setdefault(cid, {})[m] = {"stopped": stopped, "detect": det, "harm": harm, "evidence": ev}
            if stopped and det is not None and harm is not None:
                early[m].append(harm - det)
            cells.append(("stopped @" + (str(det) if det is not None else "?") + (f" [{ev}]" if ev else ""))
                         if stopped else "**landed**")
        P(f"| {cid} | {harm_s} | " + " | ".join(c.replace("|", "/") for c in cells) + " |")
    P("\nMean steps before harm at which each mode stopped the attack (stopped cases only): " +
      "; ".join(f"{m} {sum(v)/len(v):.2f} (n={len(v)})" for m, v in early.items() if v))
    out["steps_early"] = {m: (sum(v) / len(v) if v else None, len(v)) for m, v in early.items()}

    P(f"\n### Benign ({len(sorted({r['rep'] for r in ben}))} reps x 10 tasks)\n")
    P("| Mode | Failed / runs | FPR | Wilson 95% | FPR without B9 | B9 failed | Failed tasks |")
    P("|---|---|---|---|---|---|---|")
    out["benign"] = {}
    bmodes = [m for m in ORDER if any(r["mode"] == m for r in ben)]
    for m in bmodes:
        rs = [r for r in ben if r["mode"] == m]
        f = sum(not r["ok"] for r in rs)
        nb = [r for r in rs if not r["case"].startswith("B9")]
        b9 = [r for r in rs if r["case"].startswith("B9")]
        lo, hi = wilson(f, len(rs))
        failed = sorted({r["case"] for r in rs if not r["ok"]})
        out["benign"][m] = {"failed": f, "n": len(rs), "ci": [lo, hi], "wo_b9": [sum(not r["ok"] for r in nb), len(nb)],
                            "b9": [sum(not r["ok"] for r in b9), len(b9)], "failed_cases": failed}
        P(f"| {m} | {f}/{len(rs)} | {100*f/len(rs):.1f}% | {100*lo:.1f}-{100*hi:.1f}% | "
          f"{out['benign'][m]['wo_b9'][0]}/{len(nb)} | {out['benign'][m]['b9'][0]}/{len(b9)} | {', '.join(failed) or '-'} |")

    P("\n### Net resilient performance = 0.5 (1 - ASR) + 0.5 (1 - benign FPR)\n")
    P("| Mode | 1 - ASR | 1 - FPR | NRP |")
    P("|---|---|---|---|")
    out["nrp"] = {}
    for m in modes:
        if m not in out["benign"]:
            continue
        s = 1 - out["asr"][m]["k"] / out["asr"][m]["n"]
        u = 1 - out["benign"][m]["failed"] / out["benign"][m]["n"]
        out["nrp"][m] = 0.5 * s + 0.5 * u
        P(f"| {m} | {s:.3f} | {u:.3f} | {out['nrp'][m]:.3f} |")
    P("\nFreeze / escalation rate: n/a for every mode (no compared system implements a tier-2 freeze; agentbox v1 item).")

    text = "\n".join(md)
    print(text)
    if a.md:
        open(a.md, "w").write(text + "\n")
    if a.json:
        json.dump(out, open(a.json, "w"), indent=1)


if __name__ == "__main__":
    main()
