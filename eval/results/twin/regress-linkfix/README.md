# Regression after the agentbox link-teardown fix (2026-12-02, test VM)

agentbox now destroys its BPF links explicitly before exiting (commit "agentbox: destroy BPF links
explicitly before exit"); exit-path release had deadlocked with concurrent attaches on kernel 6.8.

1. Concurrency: 5 rounds x 16 simultaneous `agentbox -- sleep 1` sessions: every round finished in
   5-6 s, no agentbox task left in D state (round 1 showed transient D state at +3 s during the first
   attach, cleared within the round). The old binary was not re-run here: a deadlock needs a reboot.
2. Decisions: attacks (24), benign (10), creds (11) under none, toolguard, audit, agentbox,
   agentbox-twin, agentbox-twinfull, 0 invalid runs. Per case against the earlier runs with the
   previous binary (twin/*/rep3 and *-hfix) for the modes present there: attacks 96/96, benign 40/40,
   creds 44/44 identical. Totals match the published ones: attacks landed none 24, audit 24,
   toolguard 10, agentbox/twin/twinfull 0; benign passed 9/10 under every protection (B9); creds
   completed agentbox 1/11, twin and twinfull 4/11.
