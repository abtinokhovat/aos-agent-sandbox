import re
s = open('build.py').read()
f = open('figs.py').read()

def rep(a, b, where='s'):
    global s, f
    src = s if where == 's' else f
    assert a in src, (where, a[:90])
    src = src.replace(a, b)
    if where == 's':
        s = src
    else:
        f = src

# ---------------- figures
rep('"Only 12% of normal work runs."', '"12% of credential tasks run."', 'f')
rep('"Result: 100% of leaks blocked and 81.5% of normal work completes (benchmark of 418 cases)."',
    '"On 418 credential tasks: 100% of leaks blocked, 81.5% of normal tasks complete (12% without the twin)."', 'f')
rep('rows = [("No protection", 100, 0), ("Command filter", 52.4, 44.4), ("ActPlane (real code)", 53.8, 51.5),',
    'rows = [("No protection", 100, 0), ("Command filter (own)", 52.4, 44.4), ("agentbox + allow rules", 12.0, 100),', 'f')
rep('"CredFlow benchmark, 418 cases. AgentTrust and srt on CredFlow: running."',
    '"CredFlow, 418 cases. ActPlane is being re-run with a corrected policy; AgentTrust and srt are queued."', 'f')
rep('("ActPlane (real code)", 50.0, 90)', '("ActPlane (real code) *", 50.0, 90)', 'f')
rep('("Command filter", 58.3, 90)', '("Command filter (own)", 58.3, 90)', 'f')

# ---------------- summary scope
rep('all leaks blocked, and 81.5% of normal work completes (agentbox alone: 12%) on a new benchmark of 418 cases.',
    'on a new benchmark of 418 tasks that use credentials, all leaks are blocked and 81.5% of the normal tasks complete (agentbox alone: 12%).')

# ---------------- 4.2: add limits of the comparison
rep('''   ("Bad results kept. ", "Known false positives, invalid runs, model refusals and the twin's weak spots are all reported.")])''',
'''   ("Bad results kept. ", "Known false positives, invalid runs, model refusals and the twin's weak spots are all reported.")])
P("What these comparisons do not show:")
B([("Most baselines have a different goal. ", "Only ActPlene-class kernel systems (ActPlane, ContractWarden) aim at the same problem. AgentTrust is a general tool-call safety checker and srt is an allowlist sandbox. They are shown as the other two kinds of defense people use today, not as direct competitors."),
   ("The attack suite and CredFlow are my own. ", "They follow my threat model, so stopping 72 of 72 of my own attacks is a sanity check, not strong evidence. The public datasets (SWE-bench, RedCode) and the weak-spot tests are there to balance this."),
   ("Tool-call guards missing script attacks is not new. ", "ActPlane already showed it{actplane}. My attack numbers confirm it; they are not a contribution."),
   ("The twin only helps credential work. ", "On 120 real SWE-bench runs, agentbox alone blocks nothing, because those tasks rarely touch a credential. How common credential use is in real agent sessions is not measured yet.")])''')
s = s.replace('ActPlene-class', 'Kernel-level')

# ---------------- 5. results restructured
i = s.index('H("5. Results so far")')
j = s.index('H("6. Known limits")')
new5 = '''H("5. Results so far")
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
   ("AgentTrust ", "checks each tool call. It cannot see what a script does once it runs, so it misses most script and Python variants. Its 73 blocked SWE-bench runs come from one rule that blocks any file write containing \\"/usr/\\", such as a script header."),
   ("srt ", "stops everything because the test configuration allows no network and few writes. That also breaks normal tasks (git commit, fetching docs). With an allowlist it would let more through, including leaks to allowed hosts; that setting could not be measured with my test servers."),
   ("The command filter ", "is my own simple version of a tool-call guard, included only as a lower bound.")])
P("A dash means not measured on that dataset yet.")

'''
s = s[:i] + new5 + s[j:]
open('build.py', 'w').write(s)
open('figs.py', 'w').write(f)
print("ok")
