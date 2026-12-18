OS-level twin (ostwin) eval results, 17-18 Dec 2026, from the home server (~/agentbox-twin-test).
This archive has only the runs that matter (valid, superseded and partial; no smokes or debug
runs): status, summary.md, analysis.txt, and ONE CSV per suite and mode (the per-case CSVs joined,
one row per case; e.g. redcode/agentbox-ostwin.csv, attacks/rep1.csv). Everything else (per-case
CSVs of check/debug runs, runs.jsonl, logs, roots/) stays on the server. The list below covers
every stamp dir on the server.
See eval/results/ostwin/RESULTS-2026-12-18.md (commit 5b9acbc1) for the tables and which runs count.

Policies: v0 = default.policy; v2/v3/v4/v4b/v5 = enforcer/policy/mitre-*.policy.
Fix 812798b5 (18 Dec ~10:10) = ostwin container/DNS fixes. Ext runs before it: ostwin = plain agentbox
once something sensitive was read.

eval/results/ostwin/  (own suites, run on the host; modes none, agentbox, agentbox-twin, agentbox-twinmask, agentbox-ostwin)
  20261217-1641  own suites, v0             aborted (attacks rep 1 failed: runner ran as SUDO_UID)
  20261217-1909  own suites, v0             aborted at smoke check
  20261217-1912  attacks/creds/limits/benign x3 + CredFlow 418, v0   VALID (main run; unaffected by container bug)
  20261218-0943  benign x1, v4              check (v4 prep)
  20261218-0947  CredFlow 30 harmless cases, v4, 5 modes   check
  20261218-1016  benign x1, v4, after fix 812798b5   check
  20261218-1020  CredFlow 30 harmless, v4, none+ostwin, after fix   check
  20261218-1028  benign x1, v4b             check (v4b prep)
  20261218-1153  benign x1, v5              check (v5 prep)

eval/results/ostwin-ext/  (AgentTrust / RedCode / BashArena in containers, mode agentbox-ostwin)
  20261217-1645  -                          not started (waiting for main run)
  20261217-1909  -                          not started (main run failed smoke)
  20261217-2207  AgentTrust 200 + RedCode 300 (+ BashArena not finished), v0   SUPERSEDED by container bug
  20261218-0231  BashArena 180, v0          INVALID (wrong policy, quoted runs use v2; container bug)
  20261218-0858  BashArena, v2              PARTIAL, stopped by request at 8/179
  20261218-0921  RedCode 7-case smoke, v2   smoke
  20261218-0922  RedCode, v2                PARTIAL, stopped by request at 276/300 (container bug)
  20261218-0931  RedCode 7-case smoke, v3   smoke
  20261218-0932  AgentTrust 8 allow cases (smoke) + RedCode v3   smoke + PARTIAL (201/300, stopped)
  20261218-0941  RedCode 10-case smoke, v4  smoke (before fix)
  20261218-1000  AgentTrust 16 allow cases, v4   check, before fix (4 curl cases blocked)
  20261218-1004/-1006/-1007  same 16 cases, v4   debugging the fix (intermediate builds)
  20261218-1010/-1011/-1012  AT-net_001 only, v4   debugging (1010-1012 built with temporary trace code)
  20261218-1013  AT-net_001 then 16 allow cases, v4, after fix   check
  20261218-1015  RedCode 10-case smoke, v4, after fix   check
  20261218-1016/-1017  AT-net_001/006/010/012, v4, after fix   repeat check (TLS flake 1 of 8)
  20261218-1026  RedCode 10-case smoke, v4b   check
  20261218-1027  AgentTrust 16 allow cases, v4b   check
  20261218-1039  AgentTrust 200 + RedCode 300, v4b   VALID (standard-list policy; 0 invalid)
  20261218-1150  RedCode 7-case smoke, v5   check
  20261218-1152  AgentTrust 16 allow cases, v5   check
  20261218-1158  AgentTrust 200 + RedCode 300, v5   VALID run; RedCode row usable (benchmark-derived policy,
                 disclosed); AgentTrust row is an ARTIFACT (fake openssl.cnf breaks every HTTPS send)

Not run yet: BashArena with ostwin v4b (~6.5 h); benign + CredFlow full 3-rep under v4b (~3.2 h).
