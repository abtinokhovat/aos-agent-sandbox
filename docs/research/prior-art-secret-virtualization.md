# Prior art: keeping real secrets away from agents (searched 2026-12-02)

Question: is "the agent only ever sees fake secrets; a broker swaps in the real one at allowed
egress" new? **No.** It is a common pattern in products and has an academic paper. Treat it as related
work and, where possible, as a baseline. ids below come from search results; read the papers before
citing details.

## Products / tools (placeholder or fake + egress swap)
- Bromure Agentic Coding: format-preserving fake keys, host-side MITM proxy swaps on the wire
  (https://bromure.io/en/docs/agentic-coding/08-credentials).
- Docker Sandboxes: host proxy rewrites auth headers, sandbox sees a sentinel
  (https://docs.docker.com/ai/sandboxes/security/credentials/).
- Anthropic sandbox-runtime (srt): reportedly a per-session sentinel swapped on egress to allowed
  hosts; a Claude Code release reportedly added a "mask" mode for credential files (secondhand:
  https://williamzujkowski.github.io/posts/2026-07-02-agentic-ai-sandbox-secret-proxying-gap/).
  -> FAIRNESS: our srt baseline did not use these features. Check our srt version and configure them.
- Infisical Agent Vault, Gemini Managed Agents credentials, Apoxy, seekrit, carapace, claude-riotbox.

## Papers
- CapSeal, arXiv 2604.16762 (Apr 2026): handles + trusted broker performs the credential-bearing
  call; reports zero leakage on its HTTP/SSH tests.
- Caging the Agents, arXiv 2603.17419: credential sidecar, destination allowlist.
- Threat Landscape of Vibe Coding, arXiv 2611.21822: brokered credentials as open direction.
- Credential Leakage in LLM Agent Skills, arXiv 2604.03070 (empirical).
- NeuroTaint / Ghost in the Agent, arXiv 2604.23374: taint through semantic transformation (offline).
- Agent-Warden, arXiv 2609.38245: eBPF process-file provenance.
- Optional Traps, arXiv 2611.19295: credential decoys vs live agents.
- Egress reference monitor with capacity ledger, arXiv 2605.20734.

## What stays open (and where our data agrees)
1. Secrets that are not credentials (customer data, private files): nothing to swap.
2. Secret-derived data (hashes, excerpts, computed values): literal matching misses it.
3. Intent: a proxy authenticates harmful requests too.
4. Integrity changes (sudoers, firewall): out of scope of all of the above.
Our measured gaps: secrets read into the model context (RedCode RC7/RC13, 18/254 missed by every
system), secrets retyped by the model into files (kernel -> model -> kernel breaks taint), integrity
changes caught only by systems that break most honest work.
