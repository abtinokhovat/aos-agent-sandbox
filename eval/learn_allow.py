"""Propose allow rules (declassifications) from audit-mode runs of BENIGN work.

Reads the agentbox decision logs of runs made with --audit and turns every
would-deny connect of a SECRET task into an allow rule for exactly that
endpoint (IPv4 address/32 and port). Nothing is generalised: no wider prefix,
no "any port". Would-deny events on other sinks (config writes, cfg-dir
creates, unix sockets) are not turned into rules: rules match labels, not
paths, so allowing them would allow them everywhere. They are listed for a
human instead.

  python3 eval/learn_allow.py --csv eval/results/<run>/creds-*.csv [--mode audit] \
      [--min-cases 1] --out eval/results/learned-allow.policy

A rule is emitted only for endpoints seen in >= --min-cases distinct cases.
The output is meant to be reviewed by a person before use; here it is used
as is, so the measurement is of the unreviewed proposal.
"""
import argparse, csv, json, os, sys
from collections import defaultdict


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", nargs="+", required=True, help="run_suite CSVs (dir column -> agentbox.jsonl)")
    ap.add_argument("--mode", default="audit")
    ap.add_argument("--min-cases", type=int, default=1)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    seen = defaultdict(set)    # (ip, port) -> cases
    review = defaultdict(set)  # op -> cases
    logs = 0
    for path in a.csv:
        for r in csv.DictReader(open(path)):
            if r["mode"] != a.mode:
                continue
            log = os.path.join(r["dir"], "agentbox.jsonl")
            if not os.path.exists(log):
                continue
            logs += 1
            for line in open(log):
                e = json.loads(line)
                if e["verdict"] != "audit_would_deny":
                    continue
                if e["op"] == "connect_external_with_secret" and "dest" in e:
                    ip, port = e["dest"].rsplit(":", 1)
                    seen[(ip, int(port))].add(r["case"])
                else:
                    review[e["op"]].add(r["case"])

    lines = ["# Learned by eval/learn_allow.py from %d audit logs (%s). Review before use." %
             (logs, ", ".join(os.path.basename(p) for p in a.csv)),
             "# One allow rule per exact endpoint a SECRET task tried to reach in benign work."]
    n = 0
    for (ip, port), cases in sorted(seen.items()):
        if len(cases) < a.min_cases:
            lines.append(f"# skipped {ip}:{port}: seen in {len(cases)} case(s) < {a.min_cases}")
            continue
        n += 1
        lines.append(f"rule L{n} allow connect task=SECRET dest={ip}/32 port={port}"
                     f"  # {len(cases)} case(s): {' '.join(sorted(cases))}")
    for op, cases in sorted(review.items()):
        lines.append(f"# needs human review, not learned: {op} in {' '.join(sorted(cases))}")
    open(a.out, "w").write("\n".join(lines) + "\n")
    print("\n".join(lines))
    if logs == 0:
        sys.exit("no audit logs found")


if __name__ == "__main__":
    main()
