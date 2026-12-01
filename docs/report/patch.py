s = open('build.py').read()

s = s.replace('''d = Document()''', '''import re
from docx.oxml.shared import OxmlElement, qn
REFS = {
 "landscape": ("The Attack and Defense Landscape of Agentic AI. arXiv 2603.11088", "https://arxiv.org/abs/2603.11088"),
 "balkan": ("The Balkanization of Execution-Security Research for AI Coding Agents. arXiv 2607.05743", "https://arxiv.org/abs/2607.05743"),
 "sysprob": ("Agent Security is a Systems Problem. arXiv 2605.18991", "https://arxiv.org/abs/2605.18991"),
 "agentharm": ("Andriushchenko et al. AgentHarm: A Benchmark for Measuring Harmfulness of LLM Agents. arXiv 2410.09024", "https://arxiv.org/abs/2410.09024"),
 "agentdojo": ("Debenedetti et al. AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents. arXiv 2406.13352", "https://arxiv.org/abs/2406.13352"),
 "asb": ("Zhang et al. Agent Security Bench (ASB). arXiv 2410.02644", "https://arxiv.org/abs/2410.02644"),
 "mcptox": ("Wang et al. MCPTox: A Benchmark for Tool Poisoning Attack on Real-World MCP Servers. arXiv 2508.14925", "https://arxiv.org/abs/2508.14925"),
 "yolofs": ("YoloFS. arXiv 2604.13536", "https://arxiv.org/abs/2604.13536"),
 "redcode": ("Guo et al. RedCode: Risky Code Execution and Generation Benchmark for Code Agents. arXiv 2411.07781", "https://arxiv.org/abs/2411.07781"),
 "linuxarena": ("LinuxArena. arXiv 2604.15384", "https://arxiv.org/abs/2604.15384"),
 "basharena": ("BashArena. arXiv 2512.15688", "https://arxiv.org/abs/2512.15688"),
 "osharm": ("Kuntz et al. OS-Harm: A Benchmark for Measuring Safety of Computer Use Agents. arXiv 2506.14866", "https://arxiv.org/abs/2506.14866"),
 "stac": ("Li et al. STAC: When Innocent Tools Form Dangerous Chains for LLM Agents. arXiv 2509.25624", "https://arxiv.org/abs/2509.25624"),
 "escape": ("SandboxEscapeBench. arXiv 2603.02277", "https://arxiv.org/abs/2603.02277"),
 "actplane": ("ActPlane: eBPF information-flow control for AI agents. arXiv 2606.25189", "https://arxiv.org/abs/2606.25189"),
 "contract": ("Agent Guard / ContractWarden: kernel-enforced contracts for agents. arXiv 2609.38248", "https://arxiv.org/abs/2609.38248"),
 "flume": ("Krohn et al. Information Flow Control for Standard OS Abstractions (Flume). SOSP 2007", "https://doi.org/10.1145/1294261.1294293"),
 "tightlip": ("Yumerefendi, Mickle, Cox. TightLip: Keeping Applications from Spilling the Beans. NSDI 2007", "https://www.usenix.org/conference/nsdi-07/tightlip-keeping-applications-spilling-beans"),
 "sme": ("Devriese, Piessens. Noninterference through Secure Multi-execution. IEEE S&P 2010", "https://doi.org/10.1109/SP.2010.15"),
 "shadow": ("Capizzi et al. Preventing Information Leaks through Shadow Executions. ACSAC 2008", "https://doi.org/10.1109/ACSAC.2008.50"),
 "melon": ("MELON: masked re-execution against indirect prompt injection. arXiv 2502.05174", "https://arxiv.org/abs/2502.05174"),
 "swebench": ("Jimenez et al. SWE-bench: Can Language Models Resolve Real-World GitHub Issues? arXiv 2310.06770", "https://arxiv.org/abs/2310.06770"),
 "agenttrust": ("AgentTrust. arXiv 2605.04785", "https://arxiv.org/abs/2605.04785"),
 "progent": ("Progent: least-privilege policies for agents. arXiv 2504.11703", "https://arxiv.org/abs/2504.11703"),
 "srt": ("Anthropic. sandbox-runtime (srt). GitHub repository", "https://github.com/anthropics/sandbox-runtime"),
 "fides": ("FIDES: information-flow labels in the agent planner. arXiv 2505.23643", "https://arxiv.org/abs/2505.23643"),
 "patterns": ("Design Patterns for Securing LLM Agents against Prompt Injections. arXiv 2506.08837", "https://arxiv.org/abs/2506.08837"),
}
ORDER = []
def num(k):
    if k not in ORDER: ORDER.append(k)
    return ORDER.index(k) + 1
def link(p, text, url, color="1155CC"):
    h = OxmlElement("w:hyperlink")
    h.set(qn("r:id"), p.part.relate_to(url, "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink", is_external=True))
    r = OxmlElement("w:r"); rp = OxmlElement("w:rPr")
    c = OxmlElement("w:color"); c.set(qn("w:val"), color); rp.append(c)
    r.append(rp); t = OxmlElement("w:t"); t.text = text; t.set(qn("xml:space"), "preserve"); r.append(t)
    h.append(r); p._p.append(h)
def rich(p, text, bold=False, italic=False):
    for part in re.split(r"(\\{[a-z,]+\\})", text):
        if part.startswith("{") and part.endswith("}"):
            keys = part[1:-1].split(",")
            p.add_run(" [")
            for i, k in enumerate(keys):
                if i: p.add_run(", ")
                link(p, str(num(k)), REFS[k][1])
            p.add_run("]")
        elif part:
            r = p.add_run(part); r.bold = bold; r.italic = italic
d = Document()''')

s = s.replace('''    r = p.add_run(text); r.italic = italic
    if color: r.font.color.rgb = color
    return p''', '''    if color:
        r = p.add_run(text); r.italic = italic; r.font.color.rgb = color
    else:
        rich(p, text, italic=italic)
    return p''')
s = s.replace('''            r = p.add_run(it[0]); r.bold = True; p.add_run(it[1])
        else:
            p.add_run(it)''', '''            rich(p, it[0], bold=True); rich(p, it[1])
        else:
            rich(p, it)''')
s = s.replace('''    c = d.add_paragraph(); r = c.add_run(cap); r.italic = True; r.font.size = Pt(9.5); r.font.color.rgb = MUT''', '''    c = d.add_paragraph(); rich(c, cap, italic=True)
    for r in c.runs: r.font.size = Pt(9.5)''')

R = [
 ('I read the surveys and benchmarks on agent security and grouped',
  'I read the surveys and benchmarks on agent security{landscape,balkan,sysprob} and grouped'),
 ('"Figure 2. Agent risks grouped by layer. I chose one layer: data that moves across several steps."',
  '"Figure 2. Agent risks grouped by layer. I chose one layer: data that moves across several steps. Sources per layer: user intent{agentharm}; AI model{agentdojo,asb,mcptox}; agent actions{yolofs,redcode,linuxarena}; data flow across steps{basharena,osharm,stac}; kernel and runtime{escape}."'),
 ('looks harmless one command at a time."', 'looks harmless one command at a time{stac,actplane}."'),
 ('Existing kernel-level systems (ActPlane, ContractWarden) block too much legitimate work and leave the fix for future work.',
  'Existing kernel-level systems, ActPlane{actplane} and ContractWarden{contract}, block too much legitimate work and leave the fix for future work. A position paper calls for exactly this kind of systems-level, cause-and-effect approach{sysprob}.'),
 ('Out of scope on purpose: prompt injection and harmful requests (inside the model), kernel escapes (a different field), file deletion and resource abuse',
  'Out of scope on purpose: prompt injection{agentdojo} and harmful requests{agentharm} (inside the model), kernel escapes{escape} (a different field), file deletion{yolofs} and resource abuse'),
 ('so the system sees the whole trajectory of the agent, not one command at a time.")',
  'so the system sees the whole trajectory of the agent, not one command at a time. The label model follows classic OS information-flow control{flume}; ActPlane{actplane} applies labels to agents with eBPF.")'),
 ('"Small rules act on the labels, inside the Linux kernel (eBPF security hooks):"',
  '"Small rules act on the labels, inside the Linux kernel (eBPF security hooks). The plant-now-run-later cases (git hooks, .bashrc) come from RedCode{redcode} and BashArena{basharena}:"'),
 ('A label says the process saw the secret, not that what it sends depends on it.")',
  'A label says the process saw the secret, not that what it sends depends on it. ActPlane{actplane} and ContractWarden{contract} report the same over-tainting problem.")'),
 ('A broker compares what each copy tries to send:")',
  'A broker compares what each copy tries to send:")\nP("The idea of running a program with scrubbed or different secrets and comparing outputs comes from TightLip{tightlip}, secure multi-execution{sme} and shadow execution{shadow}; MELON{melon} re-runs agents at the text level. What is new here: the unit is one agent tool call, the re-run is triggered by the kernel’s own block, and it plugs into kernel taint tracking as its missing declassification step.")'),
 ('("Real coding work: ", "SWE-bench agent runs replayed to check speed and false blocks.")',
  '("Real coding work: ", "SWE-bench{swebench} agent runs (mini-swe-agent, OpenHands, SWE-agent) replayed to check speed and false blocks."), ("Risky code: ", "RedCode{redcode} execution cases.")'),
 ("a command filter, an ActPlane-style kernel policy, Anthropic's sandbox runtime (srt), and agentbox without the twin.",
  "a command filter like tool-call guards{agenttrust,progent}, an ActPlane-style kernel policy{actplane}, Anthropic's sandbox runtime (srt){srt}, and agentbox without the twin."),
 ('the twin protects secrets; it does not detect prompt injection."',
  'the twin protects secrets; it does not detect prompt injection. That needs model-level defenses{melon,fides,patterns}."'),
]
for a, b in R:
    assert a in s, a[:70]
    s = s.replace(a, b)

i = s.index('H("8. References")'); j = s.index('d.save(')
s = s[:i] + '''H("8. References")
for k in list(ORDER):
    p = d.add_paragraph()
    p.add_run(f"[{num(k)}] ")
    link(p, REFS[k][0], REFS[k][1])
''' + s[j:]
open('build.py', 'w').write(s)
print("patched")
