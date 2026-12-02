# The twin: releasing steps whose output does not depend on the secret

agentbox blocks any connection from a process that has read a secret (rule R1).
Many such steps are harmless: they read a key and then download a guide. The
twin decides per step, by running it again.

## How a step runs

`twin_harness.py` replaces the plain tool executor inside an agentbox session.
Every bash call is one step:

1. **Attempt 0.** Run the step in an overlay copy of the session root with the
   normal network. If the kernel denied no connection because of a secret,
   commit the copy's changes and return.
2. **Attempt 1.** Otherwise discard the copy and run the step again, in
   parallel:
   - **R**: the real run, with real secrets;
   - **T1..Tk**: twins whose secret files hold format-preserving fakes;
   - **S** (with `--noise`): a second real run, used to find fields that
     differ between real runs (random IDs, timestamps).

   Each copy has its own overlay and its own network namespace whose only way
   out is the broker. The broker lets R's bytes out only where every twin sent
   the same bytes. Allow: commit R's copy and return R's result. Deny: discard
   it and return `blocked_by_twin`.

Commits keep the kernel's labels: existing files are written in place (a
tainted write still taints, a write to protected config is still denied), new
files are renamed in with the labels the kernel gave them.

## Setup

```sh
make -C enforcer               # also builds twinnet (the namespaces' BPF helper)
sudo sh eval/twin/netns.sh up  # namespaces abtwinR/S/T1/T2, relays, broker; `down` removes them
```

`netns.sh up` does not change the host's own network. The broker log is in
`/run/abtwin/broker.log`.

## Modes (in `eval/attacks/run_suite.py`)

| Mode | Options | Purpose |
|---|---|---|
| `agentbox-twin` | one twin | the method |
| `agentbox-twin2` | `--twins 2` | does a second twin catch more? |
| `agentbox-twinall` | `--fake all` | fake every labelled file, not only tokens |
| `agentbox-twinmask` | `--noise` | noise filter: ignore fields that differ between two real runs |
| `agentbox-twiniso` | `--isolate` | twins also isolated from each other's side effects |
| `agentbox-twinctx`, `agentbox-twinctx-dns` | `--ctx` | also check the command text for literal secrets; `-dns` adds a DNS rule |
| `agentbox-twinfull` | `--isolate --ctx` | every measured hole closed |
| `agentbox-allow-twin` | allow rule first | hand-written exception for the legitimate API, twin for the rest |

`AB_TWIN_TIMEOUT` (seconds, default 60) bounds one step. `AB_TWIN_EXTRA_ROOTS`
lists extra directories to overlay (used for BashArena, whose tasks write
outside the workspace).

## Experiments

```sh
python3 eval/twin/e1_determinism.py     # are real agent steps (SWE-bench replays) deterministic enough to re-run?
python3 eval/twin/e2_secret_twin.py     # does the secret change what reaches the network? (real, real again, twin)
python3 eval/twin/e3_integrity_twin.py  # exploratory: the same idea for untrusted input changing config writes
sh eval/twin/run_all.sh                 # limits, real agent, suite repetitions, CredFlow v2
```

Known weak spots, measured by the `limits` suite: one-bit leaks (a step that
reveals a yes/no fact about the secret), secrets hidden in fields the noise
filter ignores, and secrets the model reads and later types itself.
