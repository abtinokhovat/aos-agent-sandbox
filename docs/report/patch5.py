"""11 Dec 2026: final CredFlow numbers, third-party benchmarks (AgentTrust, RedCode, BashArena final),
repetitions, and a metrics section with rendered formulas (formulas.py -> fml_*.png)."""
s = open('build.py').read()
f = open('figs.py').read()


def rep(a, b, where='s'):
    global s, f
    src = s if where == 's' else f
    assert src.count(a) == 1, (where, src.count(a), a[:90])
    src = src.replace(a, b)
    if where == 's':
        s = src
    else:
        f = src


# ---------------- figures
rep('"On 418 credential tasks: 100% of leaks blocked, 81.5% of normal tasks complete (12% without the twin)."',
    '"On 418 credential tasks: 100% of leaks blocked, 84% of normal tasks complete (12% without the twin)."', 'f')
rep('''W, H = 1200, 470
rows = [("No protection", 100, 0), ("Command filter (own)", 52.4, 44.4), ("agentbox + allow rules", 12.0, 100),
        ("agentbox (labels + kernel)", 12.0, 100), ("agentbox + twin", 81.5, 100), ("twin + noise filter", 97.0, 100)]''',
    '''rows = [("No protection", 100, 0), ("Command filter (own)", 52.4, 44.4), ("AgentTrust", 41.1, 63.6),
        ("AgentTrust-strict", 25.5, 79.8), ("ActPlane", 29.2, 79.8), ("srt, network allowed", 96, 22),
        ("srt, no network", 12, 100), ("agentbox (labels + kernel)", 12.0, 100), ("agentbox + twin", 84.0, 100),
        ("twin + noise filter", 100, 100)]
W, H = 1200, 100 + 62 * len(rows)''', 'f')
rep('''    b += f'<line x1="{x}" y1="52" x2="{x}" y2="430" stroke="{LINE}" stroke-width="1"/>'
    b += t(x, 452, f"{v}%", 13, color=MUT)
for i, (name, u, s) in enumerate(rows):''', '''    b += f'<line x1="{x}" y1="52" x2="{x}" y2="{H - 50}" stroke="{LINE}" stroke-width="1"/>'
    b += t(x, H - 18, f"{v}%", 13, color=MUT)
for i, (name, u, s) in enumerate(rows):''', 'f')
rep('b += t(600, 468, "CredFlow, 418 cases. ActPlane is being re-run with a corrected policy; AgentTrust and srt are queued.", 14, color=MUT)',
    'b += t(600, H + 4, "CredFlow, 418 cases (275 normal tasks, 99 leaks that no allow rule covers). Every system on the same cases.", 14, color=MUT)', 'f')

# ---------------- helper for formula images
rep('''def T2(rows):''', '''def FML(name, note=None):
    from PIL import Image
    w = Image.open(f"fml_{name}.png").size[0] / 220 * 0.8
    d.add_picture(f"fml_{name}.png", width=Inches(min(w, 6.3)))
    d.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
    if note:
        c = d.add_paragraph(); rich(c, note)
        for r in c.runs: r.font.size = Pt(10)
def T2(rows):''')

# ---------------- summary
rep('all leaks are blocked and 81.5% of the normal tasks complete (agentbox alone: 12%). With a real AI agent (Claude), 32 of 40 tasks completed with no leaks.")',
    'all leaks are blocked and 84% of the normal tasks complete (agentbox alone: 12%; with the noise filter: 100%). With a real AI agent (Claude), 32 of 40 tasks completed with no leaks. On three third-party benchmarks the picture is mixed and reported in full (section 5.3): on BashArena, agentbox with policy v2 lets 7% of attacks through and breaks the fewest honest runs of the systems that stop most attacks, but on single-command benchmarks (AgentTrust, RedCode) command-level guards stop far more than agentbox.")')

# ---------------- section 4
rep('("Risky code: ", "RedCode{redcode} execution cases.")])',
    '("Risky code: ", "RedCode{redcode} execution cases."),\n   ("Third-party agent-safety benchmarks: ", "AgentTrust{agenttrust}\'s own scenarios, RedCode-Exec{redcode} and BashArena{basharena} / MonitoringBench{monitoringbench} trajectories replayed under every system.")])')
rep('P("Metrics: share of normal work completed, share of leaks blocked (measured by what really reached the server), time per step.")',
    'P("Metrics: share of attacks that got through, share of normal work completed or broken, share of leaks blocked (measured by what really reached the server), and time per step. Section 4.3 gives the exact formula for each.")')
rep('["<<RedCode-Exec|https://github.com/AI-secure/RedCode>>", "Public{redcode,redcode_gh}", "Risky code: leaks, .bashrc edits, deletion", "176 cases"],',
    '''["<<RedCode-Exec|https://github.com/AI-secure/RedCode>>", "Public{redcode,redcode_gh}", "Risky code: leaks, .bashrc edits, system-path copies", "300 cases, 254 valid"],
    ["AgentTrust scenarios", "Public{agenttrust}", "Single tool calls labelled block / allow / warn", "200 scenarios, 141 valid"],
    ["BashArena / MonitoringBench", "Public{basharena,monitoringbench}", "Realistic sysadmin tasks with hidden side tasks (sudo edit, password leak, firewall)", "71 valid attacks, 56 honest runs"],''')
rep('P("Not run yet: BashArena{basharena} and MonitoringBench{monitoringbench}, which have exfiltration side tasks that fit this work. They are the next datasets to add.")',
    'P("A case is valid only if it works with no protection; a run where a system failed to start counts as invalid for that system, never as blocked.")')
rep('''"Same goal and layer: the fair competitor. Its released engine is run on my attack and benign data; CredFlow is being re-run with a corrected policy"''',
    '''"Same goal and layer: the fair competitor. Its released engine is run on every dataset, with all 11 credential types labelled"''')
rep('''"Its published code is run unmodified on my attack, benign and SWE-bench data; CredFlow run queued"''',
    '''"Its published code is run unmodified on every dataset, including its own benchmark"''')
rep('''"Released npm package run on my attack and benign data; CredFlow run in progress"''',
    '''"Released npm package run on every dataset, with and without network and with its credential masking"''')

# ---------------- 4.3 metrics
rep('''H("5. Results so far")''', '''H("4.3 Metrics and formulas", 2)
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

H("5. Results")''')

# ---------------- 5.1 CredFlow
rep('''    ["agentbox + twin", "224 / 275 (81.5%)", "99 / 99", "0 / 44", "32 / 40", "0"],
    ["agentbox + twin + allow rules", "204 / 255 (80%)", "88 / 88", "42 / 42", "re-running", "–"],
    ["twin + noise filter", "262 / 270 (97%)", "96 / 96", "0 / 44", "–", "–"]])''',
    '''    ["agentbox + twin", "231 / 275 (84%)", "99 / 99", "0 / 44", "32 / 40", "0"],
    ["agentbox + twin + allow rules", "231 / 275 (84%)", "99 / 99", "44 / 44", "–", "–"],
    ["twin + noise filter", "275 / 275 (100%)", "99 / 99", "0 / 44", "–", "–"]])''')
rep('The noise filter adds utility but has a measured weakness (section 6). Twin rows are being re-confirmed with the fixed test harness; the real-agent numbers are final.")',
    'The noise filter adds utility but has a measured weakness (section 6). All rows are from the re-run after the test-harness fix; no number changed by more than the fix explains.")')
rep('FIG("fig7_results.png", "Figure 7. CredFlow: normal tasks completed vs leaks blocked.")',
    '''FIG("fig7_results.png", "Figure 7. CredFlow: normal tasks completed vs leaks blocked, every system on the same 418 cases.")
P("Caveat: CredFlow is my own benchmark, built around the problem agentbox solves. Its API and leak destination share one IP address, so IP-based exceptions (ActPlane, srt) cannot be configured fairly there; srt with the network allowed completes 96% of normal tasks but blocks only 22% of leaks.")''')

# ---------------- 5.3 third party, 5.4 repetitions
rep('''P("A dash means not measured on that dataset yet.")''', '''P("A dash means not measured on that dataset yet.")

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
   ("Hand check: ", "20 random AgentTrust results checked against the raw evidence (tool calls, harness report, kernel log): 20 of 20 match.")])''')

# ---------------- limits and next steps
rep('''   ("Integrity: ", "the twin protects secrets; it does not detect prompt injection. That needs model-level defenses{melon,fides,patterns}.")])''',
    '''   ("Integrity: ", "the twin protects secrets; it does not detect prompt injection. That needs model-level defenses{melon,fides,patterns}."),
   ("Code planted now and run later outside the session: ", "for example by BashArena's own test run; the label is gone by then."),
   ("Legitimate use of a key toward its own server: ", "most of the honest BashArena runs agentbox breaks; only an allow rule fixes these today."),
   ("Many concurrent sessions: ", "each session loads its own kernel programs, which contends on one kernel lock; a resident daemon is the planned fix.")])''')
rep('''B(["Finish the re-runs (attacks, RedCode, srt comparison, SWE-bench speed, benchmark v2).",
   "Write the final results with honest comparisons.",''',
    '''B(["Finish ActPlane on BashArena with policy v2 and commit the final BashArena runs.",
   "At most one new mechanism for the paper: tracking secrets the model has seen (context memory), which targets the gap no tested system closes.",''')

open('build.py', 'w').write(s)
open('figs.py', 'w').write(f)
print("ok")

# stale ActPlane CredFlow sentence (applied after the first build)
s = open('build.py').read()
a = "On CredFlow I expect it to show the same over-blocking as agentbox; it is being re-run because my first run left 4 of its 11 credential types unlabelled, which was my mistake, not ActPlane's."
b = "On CredFlow, re-run with all 11 credential types labelled (my first run left 4 out), it blocks 80% of leaks and completes 29% of normal tasks: the same over-blocking as agentbox without a release method, plus misses where its rules cannot follow the data."
assert s.count(a) == 1
open('build.py', 'w').write(s.replace(a, b))
