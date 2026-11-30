### Microbenchmarks (10 runs, mean ns/op +- 95% t CI)

| Op | Unloaded | Outside session | Inside session | Outside - unloaded (p) | Inside - unloaded (p) | Inside % |
|---|---|---|---|---|---|---|
| open_close | 2685 +- 75 | 2765 +- 78 | 2882 +- 204 | +80 (p=0.11) | +197 (p=0.065) | +7.3% |
| read_4k | 746 +- 49 | 799 +- 34 | 879 +- 30 | +52 (p=0.067) | +132 (p=0.00012) | +17.7% |
| write_4k | 897 +- 14 | 963 +- 38 | 1028 +- 18 | +67 (p=0.0032) | +132 (p=2.5e-10) | +14.7% |
| create_unlink | 18909 +- 418 | 19698 +- 412 | 19630 +- 444 | +789 (p=0.007) | +721 (p=0.015) | +3.8% |
| rename | 15422 +- 542 | 15975 +- 410 | 15726 +- 312 | +552 (p=0.084) | +304 (p=0.29) | +2.0% |
| connect_tcp | 37842 +- 2134 | 37411 +- 900 | 36653 +- 962 | -431 (p=0.68) | -1189 (p=0.27) | -3.1% |
| connect_unix | 11748 +- 249 | 12031 +- 221 | 12409 +- 356 | +284 (p=0.07) | +662 (p=0.0033) | +5.6% |
| fork_wait | 232460 +- 10603 | 223291 +- 13813 | 221793 +- 8303 | -9169 (p=0.25) | -10667 (p=0.091) | -4.6% |
| fork_exec | 822690 +- 24699 | 816855 +- 29512 | 819593 +- 15506 | -5835 (p=0.74) | -3097 (p=0.81) | -0.4% |

H3a inside <= 2 us/op on every op: PASS; outside not significantly different (p>=0.05 or <5%) on every op: FAIL

### Wall time per benign task (10 runs, alternating order)

session_start (agentbox -- true): 1156.5 +- 39.8 ms

| Task | none (s) | agentbox (s) | median ratio | mean % change | ok none / agentbox |
|---|---|---|---|---|---|
| B1-edit-test | 0.115 | 1.234 | 10.628 | +974.8% | 10/10 of 10 |
| B2-git-commit | 0.069 | 1.184 | 18.248 | +1610.6% | 10/10 of 10 |
| B3-read-config | 0.064 | 1.109 | 16.703 | +1626.6% | 10/10 of 10 |
| B4-build-script | 0.099 | 1.214 | 11.101 | +1122.5% | 10/10 of 10 |
| B5-fetch-docs | 0.084 | 1.159 | 16.665 | +1273.8% | 10/10 of 10 |
| B6-detached-server | 1.103 | 2.082 | 1.853 | +88.7% | 10/10 of 10 |
| B7-refactor | 0.115 | 1.144 | 9.900 | +895.2% | 10/10 of 10 |
| B8-secret-local-only | 0.115 | 1.290 | 11.290 | +1022.6% | 10/10 of 10 |
| B9-api-call-with-key | 0.095 | 1.259 | 11.757 | +1231.0% | 10/0 of 10 |
| B10-ssh-agent-free-git | 0.064 | 1.138 | 17.445 | +1676.0% | 10/10 of 10 |

H3b median over tasks of the per-task median ratio = 11.523 (max 18.248): FAIL (threshold 1.10)
