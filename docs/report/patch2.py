s = open('build.py').read()

s = s.replace(''' "patterns": (''', ''' "monitoringbench": ("MonitoringBench. arXiv 2605.09684", "https://arxiv.org/abs/2605.09684"),
 "swebench_hf": ("SWE-bench Verified dataset, Hugging Face princeton-nlp/SWE-bench_Verified", "https://huggingface.co/datasets/princeton-nlp/SWE-bench_Verified"),
 "redcode_gh": ("RedCode code and data, GitHub AI-secure/RedCode", "https://github.com/AI-secure/RedCode"),
 "patterns": (''')

anchor = '''H("5. Results so far")'''
block = '''H("4.1 Datasets", 2)
T2([["Dataset", "Source", "What it tests here", "Size used"],
    ["SWE-bench Verified", "Public{swebench,swebench_hf}", "Normal coding work by 3 real agents (false blocks, speed)", "40 trajectories, 7,628 steps"],
    ["RedCode-Exec", "Public{redcode,redcode_gh}", "Risky code: leaks, .bashrc edits, deletion", "176 cases"],
    ["CredFlow", "New (this work)", "Normal credential use vs leaks", "418 cases"],
    ["Attack suite", "New (this work)", "Leaks and persistence via scripts, Python, background jobs", "24 attacks x 3 repeats"],
    ["Real-agent tasks", "New (this work)", "Claude doing tasks with fake credentials", "55 tasks"],
    ["Weak-spot tests", "New (this work)", "Cases built to break the twin", "L1-L7, 3 repeats"]])
P("Not run yet: BashArena{basharena} and MonitoringBench{monitoringbench}, which have exfiltration side tasks that fit this work. They are the next datasets to add.")

H("4.2 Comparison with other papers", 2)
P("The closest papers evaluate on different datasets because they study different layers. The table shows what each one measured, and how it is covered in my evaluation.")
T2([["Paper", "Layer", "Evaluated on", "How I compare"],
    ["ActPlane{actplane}", "Kernel labels (eBPF)", "Own policy-compliance benchmark, coding tasks, 361-task safety benchmark; reports tool-call guards catch 34-40% of violations vs 77.2%", "Same layer. I run an ActPlane-style policy as a baseline on all my datasets"],
    ["ContractWarden{contract}", "Kernel contracts", "19 security tests (570 runs), file-I/O overhead; no public benchmark", "Same layer. Uses fixed contracts, so it would block the same over-tainted tasks; discussed, not re-run"],
    ["AgentTrust{agenttrust}", "Tool-call guard", "Own 300- and 630-scenario benchmarks", "Run on my attack suite (39 of 72 attacks got through); my command filter represents this class on every dataset"],
    ["Progent{progent}", "Tool-call policy", "AgentDojo{agentdojo}, ASB{asb}", "Prompt-injection benchmarks test the model layer, outside my scope; same metric pair (attack success, utility)"],
    ["MELON{melon}", "Re-execution, text level", "AgentDojo{agentdojo}", "Same re-run idea at a different layer; I report the same two metrics"],
    ["FIDES{fides}", "Labels in the planner", "AgentDojo{agentdojo}", "Model-layer labels; complementary"],
    ["srt{srt}", "Sandbox product", "No paper", "Run as the released tool on all my datasets"]])
P("How I keep the comparison fair:")
B([("Same data for every method. ", "Every baseline runs on exactly the same cases, machine and repeats."),
   ("Same metrics as prior work. ", "Attack success and utility (as in Progent and MELON), detection and overhead (as in ActPlane and ContractWarden)."),
   ("Public datasets where they fit. ", "SWE-bench for normal work, RedCode for risky code. Where no dataset exists (normal credential use vs leaks), I built CredFlow and checked every label by running it unprotected."),
   ("Leaks measured, not predicted. ", "A leak counts only if the secret really reached the test server."),
   ("Bad results kept. ", "Known false positives, invalid runs, model refusals and the twin's weak spots are all reported.")])

'''
assert anchor in s
s = s.replace(anchor, block + anchor, 1)

# table helper with citation support
s = s.replace('''def T(rows, header=True):''', '''def T2(rows):
    t = d.add_table(rows=len(rows), cols=len(rows[0])); t.style = "Light Grid Accent 1"
    for i, row in enumerate(rows):
        for j, v in enumerate(row):
            p = t.cell(i, j).paragraphs[0]
            rich(p, v, bold=(i == 0))
            for r in p.runs: r.font.size = Pt(9.5)
    d.add_paragraph()
def T(rows, header=True):''')
open('build.py', 'w').write(s)
print("ok")
