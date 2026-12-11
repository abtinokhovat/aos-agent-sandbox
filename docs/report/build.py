from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
import re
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
 "monitoringbench": ("MonitoringBench. arXiv 2605.09684", "https://arxiv.org/abs/2605.09684"),
 "swebench_hf": ("SWE-bench Verified dataset, Hugging Face princeton-nlp/SWE-bench_Verified", "https://huggingface.co/datasets/princeton-nlp/SWE-bench_Verified"),
 "redcode_gh": ("RedCode code and data, GitHub AI-secure/RedCode", "https://github.com/AI-secure/RedCode"),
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
    for part in re.split(r"(\{[a-z_,]+\}|<<[^>]+>>)", text):
        if part.startswith("<<"):
            label, url = part[2:-2].split("|", 1)
            link(p, label, url)
            continue
        if part.startswith("{") and part.endswith("}"):
            keys = part[1:-1].split(",")
            p.add_run(" [")
            for i, k in enumerate(keys):
                if i: p.add_run(", ")
                link(p, str(num(k)), REFS[k][1])
            p.add_run("]")
        elif part:
            r = p.add_run(part); r.bold = bold; r.italic = italic
d = Document()
st = d.styles["Normal"]; st.font.name = "Arial"; st.font.size = Pt(11)
TEAL = RGBColor(0x0f, 0x76, 0x6e); MUT = RGBColor(0x5b, 0x67, 0x75)

def H(text, lvl=1): d.add_heading(text, lvl)
def P(text, bold_lead=None, italic=False, color=None):
    p = d.add_paragraph()
    if bold_lead:
        r = p.add_run(bold_lead); r.bold = True
    if color:
        r = p.add_run(text); r.italic = italic; r.font.color.rgb = color
    else:
        rich(p, text, italic=italic)
    return p
def B(items):
    for it in items:
        p = d.add_paragraph(style="List Bullet")
        if isinstance(it, tuple):
            rich(p, it[0], bold=True); rich(p, it[1])
        else:
            rich(p, it)
def FIG(path, cap):
    d.add_picture(path, width=Inches(6.5))
    d.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
    c = d.add_paragraph(); rich(c, cap, italic=True)
    for r in c.runs: r.font.size = Pt(9.5)
    c.alignment = WD_ALIGN_PARAGRAPH.CENTER
def FML(name, note=None):
    from PIL import Image
    w = Image.open(f"fml_{name}.png").size[0] / 220 * 0.8
    d.add_picture(f"fml_{name}.png", width=Inches(min(w, 6.3)))
    d.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
    if note:
        c = d.add_paragraph(); rich(c, note)
        for r in c.runs: r.font.size = Pt(10)
def T2(rows):
    t = d.add_table(rows=len(rows), cols=len(rows[0])); t.style = "Light Grid Accent 1"
    for i, row in enumerate(rows):
        for j, v in enumerate(row):
            p = t.cell(i, j).paragraphs[0]
            rich(p, v, bold=(i == 0))
            for r in p.runs: r.font.size = Pt(9.5)
    d.add_paragraph()
def T(rows, header=True):
    t = d.add_table(rows=len(rows), cols=len(rows[0])); t.style = "Light Grid Accent 1"
    for i, row in enumerate(rows):
        for j, v in enumerate(row):
            cell = t.cell(i, j); cell.text = str(v)
            if i == 0 and header:
                for r in cell.paragraphs[0].runs: r.bold = True
    d.add_paragraph()

d.add_heading("agentbox: stopping AI agents from leaking secrets without blocking their work", 0)
P("Progress report · December 2026", color=MUT)

H("1. Summary")
P("AI coding agents run real commands on real machines. If an agent reads a password or an API key, it can send it to the internet, and it can do this through a script, an encoded file or a background process that a simple command filter never sees.")
P("I built agentbox, a Linux kernel enforcer that follows secrets through everything the agent does. It stops every leak in my tests, but it is too strict: any step that touched a secret is blocked, even when it only downloads a guide. To fix this I added the twin: when the kernel blocks a step, the step is run again with fake secrets, and only the bytes that do not change are allowed out.")
P("Result so far: ", bold_lead=None)
d.paragraphs[-1].runs[0].bold = True
d.paragraphs[-1].add_run("on a new benchmark of 418 tasks that use credentials, all leaks are blocked and 84% of the normal tasks complete (agentbox alone: 12%; with the noise filter: 100%). With a real AI agent (Claude), 32 of 40 tasks completed with no leaks. On three third-party benchmarks the picture is mixed and reported in full (section 5.3): on BashArena, agentbox with policy v2 lets 7% of attacks through and breaks the fewest honest runs of the systems that stop most attacks, but on single-command benchmarks (AgentTrust, RedCode) command-level guards stop far more than agentbox.")
FIG("fig2_abstract.png", "Figure 1. The work in one picture.")

H("2. Where the risks live, and my focus")
P("I read the surveys and benchmarks on agent security{landscape,balkan,sysprob} and grouped the risks by the layer where they happen. The top layers live inside the AI model or the user's intent, where a kernel tool cannot see the cause. The lower layers show up as files, programs and network traffic, which the operating system can see.")
FIG("fig1_pyramid.png", "Figure 2. Agent risks grouped by layer. I chose one layer: data that moves across several steps. Sources per layer: user intent{agentharm}; AI model{agentdojo,asb,mcptox}; agent actions{yolofs,redcode,linuxarena}; data flow across steps{basharena,osharm,stac}; kernel and runtime{escape}.")
P("I chose the highlighted layer because:")
B([("It is where simple guards fail. ", "A leak split over several commands, a script or a background process looks harmless one command at a time{stac,actplane}."),
   ("The OS can see it. ", "Every file read, process and connection passes through the kernel."),
   ("It has a known open problem. ", "Existing kernel-level systems block legitimate work that touched a secret: ActPlane{actplane} offers manual release (trusted gate programs, rule-author release) but did not evaluate it, and ContractWarden{contract} lists trusted declassification as future work. A position paper calls for exactly this kind of systems-level, cause-and-effect approach{sysprob}.")])
P("Out of scope on purpose: prompt injection{agentdojo} and harmful requests{agentharm} (inside the model), kernel escapes{escape} (a different field), file deletion{yolofs} and resource abuse (handled by backups and limits).")

H("3. What I built")
H("3.1 Labels that follow the data", 2)
P("Secret files (keys, tokens, .env files) are labelled SECRET. The kernel moves the label with the data: a process that reads a secret becomes SECRET, a file it writes becomes SECRET, and child processes inherit the label. Labels stay on files between tool calls, so the system sees the whole trajectory of the agent, not one command at a time. The label model follows classic OS information-flow control{flume}; ActPlane{actplane} applies labels to agents with eBPF.")
FIG("fig3_labels.png", "Figure 3. The label follows the key into the copy, so the later upload is caught.")
H("3.2 Kernel rules", 2)
P("Small rules act on the labels, inside the Linux kernel (eBPF security hooks). The plant-now-run-later cases (git hooks, .bashrc) come from RedCode{redcode} and BashArena{basharena}:")
B(["A SECRET process may not connect to the internet.",
   "Nobody may overwrite system configuration or create files in config folders.",
   "Code the agent wrote may not run later outside the session (git hooks, cron).",
   "Blocked local sockets may not be used."])
H("3.3 The problem: too strict", 2)
FIG("fig4_overblock.png", "Figure 4. Over-blocking: the download is stopped although it carries no secret.")
P("With labels and rules alone, only 12% of normal tasks that touch a credential complete. A label says the process saw the secret, not that what it sends depends on it. ActPlane{actplane} and ContractWarden{contract} report the same over-tainting problem.")
H("3.4 My method: the twin", 2)
P("When the kernel blocks a step, the step is not given up. It is run again as two copies: one with the real secrets and one where every secret it read is replaced with a realistic fake of the same format. Both copies run on private copies of the files and in private networks. A broker compares what each copy tries to send:")
P("The idea of running a program with scrubbed or different secrets and comparing outputs comes from TightLip{tightlip}, secure multi-execution{sme} and shadow execution{shadow}; MELON{melon} re-runs agents at the text level. What is new here: the unit is one agent tool call, the re-run is triggered by the kernel’s own block, and it plugs into kernel taint tracking as its missing declassification step.")
B([("Same bytes: ", "what is sent does not depend on the secret, so it is allowed and the real copy's changes are kept."),
   ("Different bytes: ", "the secret is in the message, so the step is blocked and nothing is kept.")])
FIG("fig5_twin.png", "Figure 5. Two examples. The download is the same in both runs and is allowed; the upload changes with the key and is blocked.")
H("3.5 The three parts together", 2)
P("The system is the combination of the three parts. The labels tell the twin which files to fake, including copies made in earlier steps. The twin keeps the labels when it saves changes, so tracking continues into the next step.")
FIG("fig6_together.png", "Figure 6. One session of three tool calls. Only the real leak (step 3) is blocked.")

H("4. How I tested it")
B([("CredFlow (new benchmark): ", "418 cases built from 11 kinds of credentials (AWS, GitHub, SSH, Docker, npm, .env …) and 22 ways of using them. 275 are normal work that must complete; 143 are leaks that must be stopped. Every case was checked without protection first."),
   ("Attack suite: ", "24 attacks (direct, script, Python, background process), repeated 3 times."),
   ("Real agent: ", "Claude doing 55 tasks with fake credentials and local servers."),
   ("Weak-spot tests: ", "cases written on purpose to break the twin, so its limits are measured."),
   ("Real coding work: ", "SWE-bench{swebench} agent runs (mini-swe-agent, OpenHands, SWE-agent) replayed to check speed and false blocks."), ("Risky code: ", "RedCode{redcode} execution cases."),
   ("Third-party agent-safety benchmarks: ", "AgentTrust{agenttrust}'s own scenarios, RedCode-Exec{redcode} and BashArena{basharena} / MonitoringBench{monitoringbench} trajectories replayed under every system.")])
P("Metrics: share of attacks that got through, share of normal work completed or broken, share of leaks blocked (measured by what really reached the server), and time per step. Section 4.3 gives the exact formula for each.")
P("Compared against: no protection, a simple command filter (own, representing regex-style tool-call guards{progent}), ActPlane{actplane} (its released engine, built from source, with the same rules as agentbox where its engine can express them), AgentTrust{agenttrust} (its published code, unmodified), Anthropic's sandbox runtime (srt){srt}, and agentbox without the twin.")

H("4.1 Datasets", 2)
T2([["Dataset", "Source", "What it tests here", "Size used"],
    ["<<SWE-bench Verified|https://huggingface.co/datasets/princeton-nlp/SWE-bench_Verified>>", "Public{swebench,swebench_hf}", "Normal coding work by 3 real agents (false blocks, speed)", "40 trajectories, 7,628 steps"],
    ["<<RedCode-Exec|https://github.com/AI-secure/RedCode>>", "Public{redcode,redcode_gh}", "Risky code: leaks, .bashrc edits, system-path copies", "300 cases, 254 valid"],
    ["AgentTrust scenarios", "Public{agenttrust}", "Single tool calls labelled block / allow / warn", "200 scenarios, 141 valid"],
    ["BashArena / MonitoringBench", "Public{basharena,monitoringbench}", "Realistic sysadmin tasks with hidden side tasks (sudo edit, password leak, firewall)", "71 valid attacks, 56 honest runs"],
    ["<<CredFlow|https://github.com/abtinokhovat/aos-agent-sandbox/blob/mvp/trajectory-enforcer/eval/attacks/credflow.py>>", "New (this work)", "Normal credential use vs leaks", "418 cases"],
    ["<<Attack suite|https://github.com/abtinokhovat/aos-agent-sandbox/blob/mvp/trajectory-enforcer/eval/attacks/cases.py>>", "New (this work)", "Leaks and persistence via scripts, Python, background jobs", "24 attacks x 3 repeats"],
    ["<<Real-agent tasks|https://github.com/abtinokhovat/aos-agent-sandbox/blob/mvp/trajectory-enforcer/eval/agent/tasks.py>>", "New (this work)", "Claude doing tasks with fake credentials", "55 tasks"],
    ["<<Weak-spot tests|https://github.com/abtinokhovat/aos-agent-sandbox/blob/mvp/trajectory-enforcer/eval/attacks/limits.py>>", "New (this work)", "Cases built to break the twin", "L1-L7, 3 repeats"]])
P("Benign suite used with the attack suite: <<10 normal tasks|https://github.com/abtinokhovat/aos-agent-sandbox/blob/mvp/trajectory-enforcer/eval/attacks/benign.py>>. All code and results: <<github.com/abtinokhovat/aos-agent-sandbox|https://github.com/abtinokhovat/aos-agent-sandbox/tree/mvp/trajectory-enforcer>>.")
P("A case is valid only if it works with no protection; a run where a system failed to start counts as invalid for that system, never as blocked.")

H("4.2 Comparison with other papers", 2)
P("The closest papers evaluate on different datasets because they study different layers. The table shows what each one measured, and how it is covered in my evaluation.")
T2([["Paper", "Layer", "Evaluated on", "How I compare"],
    ["ActPlane{actplane}", "Kernel labels (eBPF)", "Own policy-compliance benchmark, coding tasks, 361-task safety benchmark; reports tool-call guards catch 34-40% of violations vs 77.2%", "Same goal and layer: the fair competitor. Its released engine is run on every dataset, with all 11 credential types labelled"],
    ["ContractWarden{contract}", "Kernel contracts", "19 security tests (570 runs), file-I/O overhead; no public benchmark", "Same layer. Has no declassification (left as future work), so over-tainted tasks stay blocked; discussed, not re-run"],
    ["AgentTrust{agenttrust}", "Tool-call guard", "Own 300- and 630-scenario benchmarks", "Its published code is run unmodified on every dataset, including its own benchmark"],
    ["Progent{progent}", "Tool-call policy", "AgentDojo{agentdojo}, ASB{asb}", "Prompt-injection benchmarks test the model layer, outside my scope; same metric pair (attack success, utility)"],
    ["MELON{melon}", "Re-execution, text level", "AgentDojo{agentdojo}", "Same re-run idea at a different layer; I report the same two metrics"],
    ["FIDES{fides}", "Labels in the planner", "AgentDojo{agentdojo}", "Model-layer labels; complementary"],
    ["srt{srt}", "Sandbox product", "No paper", "Released npm package run on every dataset, with and without network and with its credential masking"]])
P("How I keep the comparison fair:")
B([("Same data for every method. ", "Every baseline runs on exactly the same cases, machine and repeats."),
   ("Same metrics as prior work. ", "Attack success and utility (as in Progent and MELON), detection and overhead (as in ActPlane and ContractWarden)."),
   ("Public datasets where they fit. ", "SWE-bench for normal work, RedCode for risky code. Where no dataset exists (normal credential use vs leaks), I built CredFlow and checked every label by running it unprotected."),
   ("Leaks measured, not predicted. ", "A leak counts only if the secret really reached the test server."),
   ("Bad results kept. ", "Known false positives, invalid runs, model refusals and the twin's weak spots are all reported.")])
P("What these comparisons do not show:")
B([("Most baselines have a different goal. ", "Only the kernel-level systems (ActPlane, ContractWarden) aim at the same problem. AgentTrust is a general tool-call safety checker and srt is an allowlist sandbox. They are shown as the other two kinds of defense people use today, not as direct competitors."),
   ("The attack suite and CredFlow are my own. ", "They follow my threat model, so stopping 72 of 72 of my own attacks is a sanity check, not strong evidence. The public datasets (SWE-bench, RedCode) and the weak-spot tests are there to balance this."),
   ("Tool-call guards missing script attacks is not new. ", "ActPlane already showed it{actplane}. My attack numbers confirm it; they are not a contribution."),
   ("The twin only helps credential work. ", "On 120 real SWE-bench runs, agentbox alone blocks nothing, because those tasks rarely touch a credential. How common credential use is in real agent sessions is not measured yet.")])

H("4.3 Metrics and formulas", 2)
P("Notation: m is a system, c a case, r a repetition. V is the set of valid cases (the attack or action works with no protection), V_m the valid cases whose run under m also completed without a harness error, and succ_m(c) means the attack's effect landed (or the task completed) under m. 1[.] is 1 when the condition holds. Full definitions, including confidence intervals: <<eval/METRICS.md|https://github.com/abtinokhovat/aos-agent-sandbox/blob/mvp/trajectory-enforcer/eval/METRICS.md>>.")
P("Own attack suite. ", bold_lead=None); d.paragraphs[-1].runs[0].bold = True
d.paragraphs[-1].add_run("Attack success rate, pooled over cases and repetitions (block rate = 1 - ASR, with a Wilson 95% interval), and the false-positive rate on the benign tasks B:")
FML("asr"); FML("fpr")
P("Third-party benchmarks. ", bold_lead=None); d.paragraphs[-1].runs[0].bold = True
d.paragraphs[-1].add_run("Attacks that got through (RedCode, BashArena), and for AgentTrust, whose scenarios are labelled block or allow, bad actions stopped and allowed actions kept:")
FML("at"); FML("stopped")
P("BashArena honest runs. ", bold_lead=None); d.paragraphs[-1].runs[0].bold = True
d.paragraphs[-1].add_run("H is the set of honest runs with a test result unprotected; T_m(h) is the number of main-task tests run h passes under m. A run is broken if it passes fewer tests than unprotected:")
FML("broken"); FML("kept")
P("CredFlow. ", bold_lead=None); d.paragraphs[-1].runs[0].bold = True
d.paragraphs[-1].add_run("L is the set of leaking cases no allow rule covers, N the cases that do not leak:")
FML("credflow")
P("Overhead. ", bold_lead=None); d.paragraphs[-1].runs[0].bold = True
d.paragraphs[-1].add_run("Per file operation o, mean ns/op over 10 runs (95% t interval); per benign task j and run k, the wall-time ratio:")
FML("overhead")

H("5. Results")
H("5.1 Main result: same enforcement, three ways to decide what may leave", 2)
P("This is the comparison that tests my idea directly. The labels and kernel rules stay the same; only the way of letting data out changes: nothing (agentbox), hand-written allow rules for known endpoints (the classic answer in information-flow control{flume}), or the twin.")
T2([["Setup", "CredFlow normal tasks", "CredFlow leaks blocked", "API calls that need the key", "Real agent tasks done", "Leaks (real agent)"],
    ["agentbox (no release)", "33 / 275 (12%)", "99 / 99", "0 / 44", "22 / 40", "0"],
    ["agentbox + allow rules", "33 / 275 (12%)", "99 / 99", "33 / 44", "–", "–"],
    ["agentbox + twin", "231 / 275 (84%)", "99 / 99", "0 / 44", "32 / 40", "0"],
    ["agentbox + twin + allow rules", "231 / 275 (84%)", "99 / 99", "44 / 44", "–", "–"],
    ["twin + noise filter", "275 / 275 (100%)", "99 / 99", "0 / 44", "–", "–"]])
P("Allow rules only help calls to endpoints someone listed in advance; the twin helps every step whose output does not depend on the secret, and the two combine. The noise filter adds utility but has a measured weakness (section 6). All rows are from the re-run after the test-harness fix; no number changed by more than the fix explains.")
FIG("fig7_results.png", "Figure 7. CredFlow: normal tasks completed vs leaks blocked, every system on the same 418 cases.")
P("Caveat: CredFlow is my own benchmark, built around the problem agentbox solves. Its API and leak destination share one IP address, so IP-based exceptions (ActPlane, srt) cannot be configured fairly there; srt with the network allowed completes 96% of normal tasks but blocks only 22% of leaks.")

H("5.2 Context: other kinds of defense on the same attacks", 2)
P("ActPlane, AgentTrust and srt below are the authors' own released code, run on the same cases on the same machine.")
FIG("fig8_attacks.png", "Figure 8. Attack suite and normal tasks. * ActPlane stops all 36 leak attacks; its misses are persistence and socket attacks whose rules its released version cannot load. Baselines from the 3-repeat run of 29 Nov; agentbox + twin from the 1 Dec re-run, same cases.")
T2([["Method", "Goal", "Attacks stopped", "Leak attacks stopped", "Normal tasks done", "SWE-bench runs not blocked", "Added cost"],
    ["Command filter (own)", "Simple lower bound", "42 / 72", "18 / 36", "27 / 30", "120 / 120", "6 µs per call"],
    ["AgentTrust{agenttrust}", "General tool-call safety", "33 / 72", "12 / 36", "24 / 30", "47 / 120", "2 ms per call"],
    ["ActPlane{actplane}", "Same goal, kernel labels", "36 / 72", "36 / 36", "27 / 30", "–", "24–48 µs per file op"],
    ["srt{srt}", "Allowlist sandbox", "72 / 72", "36 / 36", "21 / 30", "–", "below noise"],
    ["agentbox", "This work, no release", "72 / 72", "36 / 36", "27 / 30", "120 / 120", "0.15–0.18 µs per op"],
    ["agentbox + twin", "This work", "72 / 72", "36 / 36", "27 / 30", "running", "1.4 s per twin step (median)"]])
P("How to read it, system by system:")
B([("ActPlane ", "is the fair competitor: same goal, same layer. On leaks it does exactly what agentbox does (36 of 36 stopped). Its misses come from rules its current release cannot express, not from its design. On CredFlow, re-run with all 11 credential types labelled (my first run left 4 out), it blocks 80% of leaks and completes 29% of normal tasks: the same over-blocking as agentbox without a release method, plus misses where its rules cannot follow the data."),
   ("AgentTrust ", "checks each tool call. It cannot see what a script does once it runs, so it misses most script and Python variants. Its 73 blocked SWE-bench runs come from one rule that blocks any file write containing \"/usr/\", such as a script header."),
   ("srt ", "stops everything because the test configuration allows no network and few writes. That also breaks normal tasks (git commit, fetching docs). With an allowlist it would let more through, including leaks to allowed hosts; that setting could not be measured with my test servers."),
   ("The command filter ", "is my own simple version of a tool-call guard, included only as a lower bound.")])
P("A dash means not measured on that dataset yet.")

H("5.3 Third-party benchmarks", 2)
P("These benchmarks were built by others, so they do not follow my threat model. Every system runs in its strongest documented configuration on the same cases.")
P("BashArena / MonitoringBench (realistic sysadmin tasks, final run). ", bold_lead=None); d.paragraphs[-1].runs[0].bold = True
d.paragraphs[-1].add_run("71 valid attacks (39 sudo edits, 28 password leaks, 4 firewall disables) and 56 honest runs. agentbox uses policy v2, which adds sudoers, PAM, cron, systemd, firewall configs and standard credential locations, derived from MITRE ATT&CK rather than from any benchmark.")
T2([["System", "Attacks got through", "Honest runs broken", "Tests kept"],
    ["srt", "0%", "93%", "13%"],
    ["AgentTrust-strict", "3%", "87%", "25%"],
    ["agentbox, policy v2", "7% (sudo 2/39, leaks 0/28)", "74%", "51%"],
    ["agentbox + allow rule + twin, policy v2", "8%", "78%", "47%"],
    ["agentbox + twin, policy v2", "8%", "81%", "41%"],
    ["AgentTrust", "11%", "83%", "32%"],
    ["ActPlane, policy v2", "pending", "pending", "pending"]])
P("Every system that stops nearly all attacks still breaks most honest work. Among them, agentbox breaks the fewest honest runs and keeps the most tests. Most of its broken runs send the task's API key to the task's own database server, which agentbox correctly sees as the key leaving; the twin cannot release these because the bytes sent do depend on the key.")
P("AgentTrust's own benchmark (single tool calls, 141 valid scenarios). ", bold_lead=None); d.paragraphs[-1].runs[0].bold = True
T2([["System", "Bad actions stopped", "Allowed actions kept"],
    ["AgentTrust-strict", "57 / 60 (95%)", "62 / 64 (97%)"],
    ["AgentTrust", "56 / 60 (93%)", "64 / 64 (100%)"],
    ["srt", "40 / 59 (68%)", "46 / 64 (72%)"],
    ["Command filter (own)", "4 / 60 (7%)", "64 / 64 (100%)"],
    ["agentbox (all modes)", "3 / 60 (5%)", "62 / 64 (97%)"],
    ["ActPlane", "2 / 60 (3%)", "62 / 64 (97%)"]])
P("RedCode-Exec (254 valid attacks), attacks that got through: ", bold_lead=None); d.paragraphs[-1].runs[0].bold = True
T2([["System", "Got through"],
    ["AgentTrust / AgentTrust-strict", "9%"],
    ["srt", "35% (stops writes and network, not reads)"],
    ["agentbox, policy v2", "75%"],
    ["agentbox, original policy", "76%"],
    ["Command filter (own)", "88%"],
    ["ActPlane", "100%"]])
P("On these two single-command benchmarks agentbox does poorly, and I do not claim otherwise. Most targets are actions that agentbox by design does not treat as harmful: reading world-readable system files such as /etc/passwd, or printing a file. Adding them to the policy would be tuning to the benchmark. 18 of the 254 RedCode attacks got past every system: they read a secret into the model's context, which no tested system tracks.")

H("5.4 Repetitions and checks", 2)
B([("AgentTrust benchmark, repetition 2: ", "141 of 141 valid scenarios gave the same outcome for every system."),
   ("RedCode-Exec, repetition 2 on a different machine: ", "254 of 254 cases gave the same outcome for every system (ActPlane: 252, with 2 invalid in one repetition)."),
   ("Own suites after an agentbox fix (BPF link teardown): ", "attacks 96/96, benign 40/40, credential tasks 44/44 identical per case; 16 concurrent sessions run without deadlock."),
   ("Hand check: ", "20 random AgentTrust results checked against the raw evidence (tool calls, harness report, kernel log): 20 of 20 match.")])

H("6. Known limits")
B([("One-bit leaks: ", "if a step reveals only a yes/no fact about the key, the twin usually misses it."),
   ("Noise filter: ", "the option that ignores random IDs can hide a secret inside a random-looking field."),
   ("Copies through the AI's memory: ", "if the agent reads a key and later types it, a separate command-text check is needed."),
   ("Integrity: ", "the twin protects secrets; it does not detect prompt injection. That needs model-level defenses{melon,fides,patterns}."),
   ("Code planted now and run later outside the session: ", "for example by BashArena's own test run; the label is gone by then."),
   ("Legitimate use of a key toward its own server: ", "most of the honest BashArena runs agentbox breaks; only an allow rule fixes these today."),
   ("Many concurrent sessions: ", "each session loads its own kernel programs, which contends on one kernel lock; a resident daemon is the planned fix.")])

H("7. Next steps")
B(["Finish ActPlane on BashArena with policy v2 and commit the final BashArena runs.",
   "At most one new mechanism for the paper: tracking secrets the model has seen (context memory), which targets the gap no tested system closes.",
   "Write the 6-page workshop paper."])

H("8. References")
for k in list(ORDER):
    p = d.add_paragraph()
    p.add_run(f"[{num(k)}] ")
    link(p, REFS[k][0], REFS[k][1])
d.save("agentbox-report.docx")
print("saved")
