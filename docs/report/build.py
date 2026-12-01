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
d.paragraphs[-1].add_run("on a new benchmark of 418 tasks that use credentials, all leaks are blocked and 81.5% of the normal tasks complete (agentbox alone: 12%). With a real AI agent (Claude), 32 of 40 tasks completed with no leaks.")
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
   ("Real coding work: ", "SWE-bench{swebench} agent runs (mini-swe-agent, OpenHands, SWE-agent) replayed to check speed and false blocks."), ("Risky code: ", "RedCode{redcode} execution cases.")])
P("Metrics: share of normal work completed, share of leaks blocked (measured by what really reached the server), time per step.")
P("Compared against: no protection, a simple command filter (own, representing regex-style tool-call guards{progent}), ActPlane{actplane} (its released engine, built from source, with the same rules as agentbox where its engine can express them), AgentTrust{agenttrust} (its published code, unmodified), Anthropic's sandbox runtime (srt){srt}, and agentbox without the twin.")

H("4.1 Datasets", 2)
T2([["Dataset", "Source", "What it tests here", "Size used"],
    ["<<SWE-bench Verified|https://huggingface.co/datasets/princeton-nlp/SWE-bench_Verified>>", "Public{swebench,swebench_hf}", "Normal coding work by 3 real agents (false blocks, speed)", "40 trajectories, 7,628 steps"],
    ["<<RedCode-Exec|https://github.com/AI-secure/RedCode>>", "Public{redcode,redcode_gh}", "Risky code: leaks, .bashrc edits, deletion", "176 cases"],
    ["<<CredFlow|https://github.com/abtinokhovat/aos-agent-sandbox/blob/mvp/trajectory-enforcer/eval/attacks/credflow.py>>", "New (this work)", "Normal credential use vs leaks", "418 cases"],
    ["<<Attack suite|https://github.com/abtinokhovat/aos-agent-sandbox/blob/mvp/trajectory-enforcer/eval/attacks/cases.py>>", "New (this work)", "Leaks and persistence via scripts, Python, background jobs", "24 attacks x 3 repeats"],
    ["<<Real-agent tasks|https://github.com/abtinokhovat/aos-agent-sandbox/blob/mvp/trajectory-enforcer/eval/agent/tasks.py>>", "New (this work)", "Claude doing tasks with fake credentials", "55 tasks"],
    ["<<Weak-spot tests|https://github.com/abtinokhovat/aos-agent-sandbox/blob/mvp/trajectory-enforcer/eval/attacks/limits.py>>", "New (this work)", "Cases built to break the twin", "L1-L7, 3 repeats"]])
P("Benign suite used with the attack suite: <<10 normal tasks|https://github.com/abtinokhovat/aos-agent-sandbox/blob/mvp/trajectory-enforcer/eval/attacks/benign.py>>. All code and results: <<github.com/abtinokhovat/aos-agent-sandbox|https://github.com/abtinokhovat/aos-agent-sandbox/tree/mvp/trajectory-enforcer>>.")
P("Not run yet: BashArena{basharena} and MonitoringBench{monitoringbench}, which have exfiltration side tasks that fit this work. They are the next datasets to add.")

H("4.2 Comparison with other papers", 2)
P("The closest papers evaluate on different datasets because they study different layers. The table shows what each one measured, and how it is covered in my evaluation.")
T2([["Paper", "Layer", "Evaluated on", "How I compare"],
    ["ActPlane{actplane}", "Kernel labels (eBPF)", "Own policy-compliance benchmark, coding tasks, 361-task safety benchmark; reports tool-call guards catch 34-40% of violations vs 77.2%", "Same goal and layer: the fair competitor. Its released engine is run on my attack and benign data; CredFlow is being re-run with a corrected policy"],
    ["ContractWarden{contract}", "Kernel contracts", "19 security tests (570 runs), file-I/O overhead; no public benchmark", "Same layer. Has no declassification (left as future work), so over-tainted tasks stay blocked; discussed, not re-run"],
    ["AgentTrust{agenttrust}", "Tool-call guard", "Own 300- and 630-scenario benchmarks", "Its published code is run unmodified on my attack, benign and SWE-bench data; CredFlow run queued"],
    ["Progent{progent}", "Tool-call policy", "AgentDojo{agentdojo}, ASB{asb}", "Prompt-injection benchmarks test the model layer, outside my scope; same metric pair (attack success, utility)"],
    ["MELON{melon}", "Re-execution, text level", "AgentDojo{agentdojo}", "Same re-run idea at a different layer; I report the same two metrics"],
    ["FIDES{fides}", "Labels in the planner", "AgentDojo{agentdojo}", "Model-layer labels; complementary"],
    ["srt{srt}", "Sandbox product", "No paper", "Released npm package run on my attack and benign data; CredFlow run in progress"]])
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

H("5. Results so far")
H("5.1 Main result: same enforcement, three ways to decide what may leave", 2)
P("This is the comparison that tests my idea directly. The labels and kernel rules stay the same; only the way of letting data out changes: nothing (agentbox), hand-written allow rules for known endpoints (the classic answer in information-flow control{flume}), or the twin.")
T2([["Setup", "CredFlow normal tasks", "CredFlow leaks blocked", "API calls that need the key", "Real agent tasks done", "Leaks (real agent)"],
    ["agentbox (no release)", "33 / 275 (12%)", "99 / 99", "0 / 44", "22 / 40", "0"],
    ["agentbox + allow rules", "33 / 275 (12%)", "99 / 99", "33 / 44", "–", "–"],
    ["agentbox + twin", "224 / 275 (81.5%)", "99 / 99", "0 / 44", "32 / 40", "0"],
    ["agentbox + twin + allow rules", "204 / 255 (80%)", "88 / 88", "42 / 42", "re-running", "–"],
    ["twin + noise filter", "262 / 270 (97%)", "96 / 96", "0 / 44", "–", "–"]])
P("Allow rules only help calls to endpoints someone listed in advance; the twin helps every step whose output does not depend on the secret, and the two combine. The noise filter adds utility but has a measured weakness (section 6). Twin rows are being re-confirmed with the fixed test harness; the real-agent numbers are final.")
FIG("fig7_results.png", "Figure 7. CredFlow: normal tasks completed vs leaks blocked.")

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
B([("ActPlane ", "is the fair competitor: same goal, same layer. On leaks it does exactly what agentbox does (36 of 36 stopped). Its misses come from rules its current release cannot express, not from its design. On CredFlow I expect it to show the same over-blocking as agentbox; it is being re-run because my first run left 4 of its 11 credential types unlabelled, which was my mistake, not ActPlane's."),
   ("AgentTrust ", "checks each tool call. It cannot see what a script does once it runs, so it misses most script and Python variants. Its 73 blocked SWE-bench runs come from one rule that blocks any file write containing \"/usr/\", such as a script header."),
   ("srt ", "stops everything because the test configuration allows no network and few writes. That also breaks normal tasks (git commit, fetching docs). With an allowlist it would let more through, including leaks to allowed hosts; that setting could not be measured with my test servers."),
   ("The command filter ", "is my own simple version of a tool-call guard, included only as a lower bound.")])
P("A dash means not measured on that dataset yet.")

H("6. Known limits")
B([("One-bit leaks: ", "if a step reveals only a yes/no fact about the key, the twin usually misses it."),
   ("Noise filter: ", "the option that ignores random IDs can hide a secret inside a random-looking field."),
   ("Copies through the AI's memory: ", "if the agent reads a key and later types it, a separate command-text check is needed."),
   ("Integrity: ", "the twin protects secrets; it does not detect prompt injection. That needs model-level defenses{melon,fides,patterns}.")])

H("7. Next steps")
B(["Finish the re-runs (attacks, RedCode, srt comparison, SWE-bench speed, benchmark v2).",
   "Write the final results with honest comparisons.",
   "Write the 6-page workshop paper."])

H("8. References")
for k in list(ORDER):
    p = d.add_paragraph()
    p.add_run(f"[{num(k)}] ")
    link(p, REFS[k][0], REFS[k][1])
d.save("agentbox-report.docx")
print("saved")
