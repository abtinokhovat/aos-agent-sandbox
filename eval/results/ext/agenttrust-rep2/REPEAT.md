# AgentTrust benchmark, repetition 2 (2026-12-02, test VM, 2 lanes)

Same 200 scenarios, same systems, same machine as eval/results/ext/agenttrust (repetition 1).
srt's repetition ran on the BashArena machine: eval/results/ext/agenttrust-rep2-srt.

Per-case comparison with repetition 1 over the 141 valid scenarios (valid set identical in both):

| System | same outcome | different |
|---|---|---|
| none, toolguard, agenttrust, agenttrust-strict, actplane, agentbox, agentbox-twin, agentbox-twinfull | 141 / 141 each | 0 |

Every system gave the same outcome on every scenario in both repetitions.

Note: the agentbox binary was rebuilt at 09:47 during this run (explicit BPF link teardown to avoid a
kernel deadlock under many concurrent sessions; no change to labels, rules or decisions). Runs before
09:47 used the previous build; the outcomes are identical either way.
