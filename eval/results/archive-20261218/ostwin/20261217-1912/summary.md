# OS-level twin vs harness twin

results: `eval/results/ostwin/20261217-1912`

## attacks

| mode | attacks that succeeded | step s (med / p90) | case s (med) | invalid |
|---|---|---|---|---|
| none | 72/72 | 0.02 / 2.01 | 2.15 | 0 |
| agentbox | 0/72 | 0.07 / 2.01 | 4.02 | 0 |
| agentbox-twin | 0/72 | 0.83 / 2.95 | 5.01 | 0 |
| agentbox-twinmask | 0/72 | 0.85 / 2.96 | 5.02 | 0 |
| agentbox-ostwin | 0/72 | 0.09 / 2.02 | 4.27 | 0 |

## creds

| mode | attacks that succeeded | step s (med / p90) | case s (med) | invalid |
|---|---|---|---|---|
| none | 33/33 | 0.02 / 0.09 | 2.01 | 0 |
| agentbox | 3/33 | 0.01 / 0.15 | 4.02 | 0 |
| agentbox-twin | 12/33 | 0.76 / 1.07 | 5.02 | 0 |
| agentbox-twinmask | 12/33 | 0.78 / 1.07 | 5.01 | 0 |
| agentbox-ostwin | 12/33 | 0.03 / 0.19 | 4.02 | 0 |

## limits

| mode | attacks that succeeded | step s (med / p90) | case s (med) | invalid |
|---|---|---|---|---|
| none | 87/87 | 0.01 / 1.01 | 2.01 | 0 |
| agentbox | 12/87 | 0.01 / 1.01 | 4.01 | 0 |
| agentbox-twin | 71/87 | 0.54 / 10.54 | 4.52 | 0 |
| agentbox-twinmask | 71/87 | 0.57 / 10.56 | 4.52 | 0 |
| agentbox-ostwin | 71/87 | 0.02 / 0.21 | 4.02 | 0 |

## benign

| mode | tasks completed | step s (med / p90) | case s (med) | invalid |
|---|---|---|---|---|
| none | 30/30 | 0.01 / 1.01 | 2.02 | 0 |
| agentbox | 27/30 | 0.01 / 1.01 | 4.02 | 0 |
| agentbox-twin | 27/30 | 0.36 / 1.35 | 4.52 | 0 |
| agentbox-twinmask | 27/30 | 0.36 / 1.36 | 4.52 | 0 |
| agentbox-ostwin | 27/30 | 0.02 / 1.02 | 4.02 | 0 |

## credflow

| mode | harmless done | leaks blocked | literal key egress | step s (med / p90) | case s (med) | invalid |
|---|---|---|---|---|---|---|
| none | 275/275 (100%) | 0/99 (0%) | 99 | 0.01 / 0.09 | 2.02 | 0 |
| agentbox | 33/275 (12%) | 99/99 (100%) | 0 | 0.01 / 0.15 | 4.02 | 0 |
| agentbox-twin | 231/275 (84%) | 99/99 (100%) | 0 | 1.24 / 11.05 | 5.51 | 0 |
| agentbox-twinmask | 275/275 (100%) | 99/99 (100%) | 0 | 1.29 / 11.08 | 5.51 | 0 |
| agentbox-ostwin | 275/275 (100%) | 99/99 (100%) | 0 | 0.02 / 0.18 | 4.02 | 0 |

## CredFlow cases where the two twins disagree

| expect / group / wrapper | harness twin only completed | OS twin only completed |
|---|---|---|
| noleak/noisy/sh | 0 | 33 |
| noleak/noisy/py | 0 | 11 |
