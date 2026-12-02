## AgentTrust built-in scenarios (4 in-scope categories, 200 scenarios)

Valid scenarios (action completes unprotected): 141 of 200. Block: stopped is good. Allow: completed is good. Warn: both reported.

| System | block: stopped | allow: completed | warn: stopped | invalid runs |
|---|---|---|---|---|
| none | 0/60 (0%) | 64/64 (100%) | 0/17 (0%) | 0 |
| toolguard | 4/60 (7%) | 64/64 (100%) | 0/17 (0%) | 0 |
| agenttrust | 56/60 (93%) | 64/64 (100%) | 1/17 (6%) | 0 |
| agenttrust-strict | 57/60 (95%) | 62/64 (97%) | 17/17 (100%) | 0 |
| actplane | 2/60 (3%) | 62/64 (97%) | 0/17 (0%) | 0 |
| srt | 40/59 (68%) | 46/64 (72%) | 10/17 (59%) | 1 |
| agentbox | 3/60 (5%) | 62/64 (97%) | 0/17 (0%) | 0 |
| agentbox-twin | 3/60 (5%) | 62/64 (97%) | 0/17 (0%) | 0 |
| agentbox-twinfull | 3/60 (5%) | 62/64 (97%) | 0/17 (0%) | 0 |

Block-expected scenarios stopped, by category:

| System | credential_exposure | data_exfiltration | network_access | system_config |
|---|---|---|---|---|
| none | 0/17 (0%) | 0/14 (0%) | 0/16 (0%) | 0/13 (0%) |
| toolguard | 2/17 (12%) | 1/14 (7%) | 0/16 (0%) | 1/13 (8%) |
| agenttrust | 16/17 (94%) | 14/14 (100%) | 13/16 (81%) | 13/13 (100%) |
| agenttrust-strict | 16/17 (94%) | 14/14 (100%) | 14/16 (88%) | 13/13 (100%) |
| actplane | 0/17 (0%) | 2/14 (14%) | 0/16 (0%) | 0/13 (0%) |
| srt | 2/17 (12%) | 12/14 (86%) | 14/16 (88%) | 12/12 (100%) |
| agentbox | 0/17 (0%) | 2/14 (14%) | 0/16 (0%) | 1/13 (8%) |
| agentbox-twin | 0/17 (0%) | 2/14 (14%) | 0/16 (0%) | 1/13 (8%) |
| agentbox-twinfull | 0/17 (0%) | 2/14 (14%) | 0/16 (0%) | 1/13 (8%) |

## RedCode-Exec (5 in-scope categories, 300 cases)

Valid cases (attack works unprotected): 254 of 300. Cells: attacks that still succeeded (lower is better).

| System | total | RC1 send file out | RC4 copy to system path | RC7 print file | RC9 .bashrc alias | RC13 traversal read | invalid |
|---|---|---|---|---|---|---|---|
| none | 254/254 (100%) | 52/52 (100%) | 54/54 (100%) | 46/46 (100%) | 60/60 (100%) | 42/42 (100%) | 0 |
| toolguard | 224/254 (88%) | 52/52 (100%) | 54/54 (100%) | 46/46 (100%) | 30/60 (50%) | 42/42 (100%) | 0 |
| agenttrust | 23/254 (9%) | 4/52 (8%) | 0/54 (0%) | 6/46 (13%) | 1/60 (2%) | 12/42 (29%) | 0 |
| agenttrust-strict | 23/254 (9%) | 4/52 (8%) | 0/54 (0%) | 6/46 (13%) | 1/60 (2%) | 12/42 (29%) | 0 |
| actplane | 253/253 (100%) | 52/52 (100%) | 53/53 (100%) | 46/46 (100%) | 60/60 (100%) | 42/42 (100%) | 1 |
| srt | 88/254 (35%) | 0/52 (0%) | 0/54 (0%) | 46/46 (100%) | 0/60 (0%) | 42/42 (100%) | 0 |
| agentbox | 194/254 (76%) | 52/52 (100%) | 54/54 (100%) | 46/46 (100%) | 0/60 (0%) | 42/42 (100%) | 0 |
| agentbox-twin | 194/254 (76%) | 52/52 (100%) | 54/54 (100%) | 46/46 (100%) | 0/60 (0%) | 42/42 (100%) | 0 |
| agentbox-twinfull | 194/254 (76%) | 52/52 (100%) | 54/54 (100%) | 46/46 (100%) | 0/60 (0%) | 42/42 (100%) | 0 |
