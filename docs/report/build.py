from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
d = Document()
st = d.styles["Normal"]; st.font.name = "Arial"; st.font.size = Pt(11)
TEAL = RGBColor(0x0f, 0x76, 0x6e); MUT = RGBColor(0x5b, 0x67, 0x75)

def H(text, lvl=1): d.add_heading(text, lvl)
def P(text, bold_lead=None, italic=False, color=None):
    p = d.add_paragraph()
    if bold_lead:
        r = p.add_run(bold_lead); r.bold = True
    r = p.add_run(text); r.italic = italic
    if color: r.font.color.rgb = color
    return p
def B(items):
    for it in items:
        p = d.add_paragraph(style="List Bullet")
        if isinstance(it, tuple):
            r = p.add_run(it[0]); r.bold = True; p.add_run(it[1])
        else:
            p.add_run(it)
def FIG(path, cap):
    d.add_picture(path, width=Inches(6.4))
    d.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
    c = d.add_paragraph(); r = c.add_run(cap); r.italic = True; r.font.size = Pt(9.5); r.font.color.rgb = MUT
    c.alignment = WD_ALIGN_PARAGRAPH.CENTER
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
d.paragraphs[-1].add_run("all leaks blocked, and 81.5% of normal work completes (agentbox alone: 12%) on a new benchmark of 418 cases. With a real AI agent (Claude), 32 of 40 tasks completed with no leaks.")
FIG("fig2_abstract.png", "Figure 1. The work in one picture.")

H("2. Where the risks live, and my focus")
P("I read the surveys and benchmarks on agent security and grouped the risks by the layer where they happen. The top layers live inside the AI model or the user's intent, where a kernel tool cannot see the cause. The lower layers show up as files, programs and network traffic, which the operating system can see.")
FIG("fig1_pyramid.png", "Figure 2. Agent risks grouped by layer. I chose one layer: data that moves across several steps.")
P("I chose the highlighted layer because:")
B([("It is where simple guards fail. ", "A leak split over several commands, a script or a background process looks harmless one command at a time."),
   ("The OS can see it. ", "Every file read, process and connection passes through the kernel."),
   ("It has a known open problem. ", "Existing kernel-level systems (ActPlane, ContractWarden) block too much legitimate work and leave the fix for future work.")])
P("Out of scope on purpose: prompt injection and harmful requests (inside the model), kernel escapes (a different field), file deletion and resource abuse (handled by backups and limits).")

H("3. What I built")
H("3.1 Labels that follow the data", 2)
P("Secret files (keys, tokens, .env files) are labelled SECRET. The kernel moves the label with the data: a process that reads a secret becomes SECRET, a file it writes becomes SECRET, and child processes inherit the label. Labels stay on files between tool calls, so the system sees the whole trajectory of the agent, not one command at a time.")
FIG("fig3_labels.png", "Figure 3. The label follows the key into the copy, so the later upload is caught.")
H("3.2 Kernel rules", 2)
P("Small rules act on the labels, inside the Linux kernel (eBPF security hooks):")
B(["A SECRET process may not connect to the internet.",
   "Nobody may overwrite system configuration or create files in config folders.",
   "Code the agent wrote may not run later outside the session (git hooks, cron).",
   "Blocked local sockets may not be used."])
H("3.3 The problem: too strict", 2)
FIG("fig4_overblock.png", "Figure 4. Over-blocking: the download is stopped although it carries no secret.")
P("With labels and rules alone, only 12% of normal tasks that touch a credential complete. A label says the process saw the secret, not that what it sends depends on it.")
H("3.4 My method: the twin", 2)
P("When the kernel blocks a step, the step is not given up. It is run again as two copies: one with the real secrets and one where every secret it read is replaced with a realistic fake of the same format. Both copies run on private copies of the files and in private networks. A broker compares what each copy tries to send:")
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
   ("Real coding work: ", "SWE-bench agent runs replayed to check speed and false blocks.")])
P("Metrics: share of normal work completed, share of leaks blocked (measured by what really reached the server), time per step.")
P("Compared against: no protection, a command filter, an ActPlane-style kernel policy, Anthropic's sandbox runtime (srt), and agentbox without the twin.")

H("5. Results so far")
FIG("fig7_results.png", "Figure 7. CredFlow benchmark: normal work completed vs leaks blocked.")
T([["Real agent (Claude)", "No protection", "agentbox", "agentbox + twin"],
   ["Tasks completed", "39 / 40", "22 / 40", "32 / 40"],
   ["Secret leaks", "–", "0", "0"]])
B(["Attacks: agentbox and the twin stopped every attack in every repeat so far (2 of 3 repeats done).",
   "Speed: steps that never touch a secret skip the twin; when the twin runs, a step takes 1.4 s (median).",
   "Claude's own safety filter refused 15 of the 55 tasks before the sandbox acted; these are reported separately.",
   "The twin rows of the benchmark are being re-confirmed after fixing bugs in my test setup; the real-agent numbers are final."])

H("6. Known limits")
B([("One-bit leaks: ", "if a step reveals only a yes/no fact about the key, the twin usually misses it."),
   ("Noise filter: ", "the option that ignores random IDs can hide a secret inside a random-looking field."),
   ("Copies through the AI's memory: ", "if the agent reads a key and later types it, a separate command-text check is needed."),
   ("Integrity: ", "the twin protects secrets; it does not detect prompt injection.")])

H("7. Next steps")
B(["Finish the re-runs (attacks, RedCode, srt comparison, SWE-bench speed, benchmark v2).",
   "Write the final results with honest comparisons.",
   "Write the 6-page workshop paper."])

H("8. References")
refs = [
 "ActPlane: eBPF information-flow control for agents. arXiv 2606.25189",
 "Agent Guard / ContractWarden: kernel-enforced contracts. arXiv 2609.38248",
 "MELON: masked re-execution for agent attacks. arXiv 2502.05174",
 "TightLip (Yumerefendi et al., NSDI 2007); Secure Multi-Execution (Devriese & Piessens, IEEE S&P 2010); Shadow execution (Capizzi et al., ACSAC 2008); Flume (Krohn et al., SOSP 2007)",
 "Agent Security is a Systems Problem. arXiv 2605.18991",
 "The Balkanization of Execution-Security Research for AI Coding Agents. arXiv 2607.05743",
 "The Attack and Defense Landscape of Agentic AI. arXiv 2603.11088",
 "AgentTrust. arXiv 2605.04785 · Progent. arXiv 2504.11703 · Conseca. arXiv 2501.17070 · FIDES. arXiv 2505.23643",
 "Threat sources: SandboxEscapeBench 2603.02277 · BashArena 2512.15688 · OS-Harm 2506.14866 · Agent Security Bench 2410.02644 · MCPTox 2508.14925 · AgentDojo (Debenedetti et al., 2024) · YoloFS 2604.13536 · LinuxArena 2604.15384 · STAC 2509.25624 · AgentHarm 2410.09024",
 "Datasets: SWE-bench Verified (Jimenez et al., arXiv 2310.06770; trajectories from mini-swe-agent, OpenHands, SWE-agent) · RedCode (Guo et al., arXiv 2411.07781, github.com/AI-secure/RedCode)",
 "Tools: Anthropic sandbox runtime, github.com/anthropics/sandbox-runtime",
]
for r in refs:
    d.add_paragraph(r, style="List Number")
d.save("agentbox-report.docx")
print("saved")
