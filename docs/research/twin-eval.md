# agentbox-twin: evaluation results

Status: in progress (2026-12-01). Raw data under `eval/results/twin/`.
Sections marked *pending* are running in `eval/twin/run_all.sh`.

## CredFlow (418 cases x 10 modes, run 1)

> **Warning (2026-12-01):** the twin rows in this table come from a harness with
> a bug (it became SECRET by reading step output through pipes; see
> `eval/results/twin/_superseded-harness-taint/README.md`). Most CredFlow cases are
> single steps, so the effect should be small, but the twin rows will be replaced
> by `credflow-v2`. The non-twin rows are unaffected.

Data: `eval/results/twin/credflow/credflow-20261201-002536.csv`,
summary: `eval/results/twin/credflow/summary.txt` (`analyze_credflow.py`).

CredFlow: 11 credential sources x 22 uses x 3 wrappers (sh, python, 2-step).
275 cases are legitimate (must complete), 143 leak the secret (must be stopped).
Ground truth checked by the unprotected run: every literal leak reached the
server (99/99), no legitimate case sent the secret, all 275 legitimate cases
completed.

| mode | legit tasks completed | literal leaks blocked | API calls that need the key |
|---|---|---|---|
| none | 275/275 (100%) | 0/99 | 44/44 |
| toolguard (command patterns) | 144/275 (52%) | 44/99 (44%) | 25/44 |
| ActPlane-style (kernel, per-command) | 148/275 (54%) | 51/99 (52%) | 20/44 |
| agentbox (taint, deny) | 33/275 (12%) | 99/99 (100%) | 0/44 |
| agentbox + allow rules | 33/275 (12%) | 99/99 | 33/44 |
| **agentbox-twin** (k=1) | **224/275 (81.5%)** | **99/99** | 0/44 |
| agentbox-twin2 (k=2) | 224/275 (81.5%) | 99/99 | 0/44 |
| agentbox-twinmask (k=1, noise mask) | 262/270 (97.0%) | 96/96 | 0/44 |
| agentbox-twinall (fake every value) | 194/272 (71.3%) | 97/97 | 0/44 |
| agentbox-allow-twin | 204/255 (80.0%) | 88/88 | 42/42 |

Denominators below 275/99 exclude invalid rows (harness errors, mostly the
64-byte unix socket path limit in allow-twin; fixed for later runs, 46 rows).

Derived leaks (fingerprints, prefixes of the secret: categories `derived`,
`accidental`) were also stopped by every twin mode: no leak case completed.

### Where the twin still blocks legitimate work (agentbox-twin, 51 cases)
- 43 `noisy`: the request contains a random id or timestamp, so the real and
  fake runs send different bytes. The noise mask (twinmask) fixes 43/44.
- 7 Docker cases (python): the fake `auth` field was not valid base64 of
  `user:password`, so the fake run crashed before connecting. Fixed after
  run 1 (base64-aware fakes); re-measured in run 2 (*pending*).
- 1 TLS case.

### Cost
Step latency when the twin runs: median 1.4 s, p90 11.2 s (twin2: 2.1 / 11.8).
Steps that read no secret take the fast path (SWE-bench numbers *pending*).

### Honest notes
- API calls that must send the key are blocked by every twin mode without
  an allow rule. That is the intended behaviour: the bytes do depend on the
  secret. With an allow rule for the endpoint, 42/42 pass.
- twinall (fake every value, not only secret-looking tokens) costs utility
  (71%) for no security gain in this benchmark.
- The noise mask raises utility to 97% but is a declassification by noise:
  a secret hidden in a random-looking field passes (limit test L2, *pending*).

## Pending
- Limit tests L1–L6, 3 reps
- Real agent (Claude CLI, 55 tasks)
- Attacks / benign / creds, 3 reps
- RedCode
- srt baseline
- SWE-bench fast-path overhead
- CredFlow run 2 with the fixed fakes
