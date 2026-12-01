s = open('build.py').read()

def rep(a, b):
    global s
    assert a in s, a[:80]
    s = s.replace(a, b)

rep("an ActPlane-style kernel policy{actplane}", "ActPlane{actplane} (its released engine, built from source, with the same rules as agentbox where its engine can express them), AgentTrust{agenttrust} (its published code, unmodified)")
rep('a command filter like tool-call guards{agenttrust,progent}, ', 'a simple command filter (own, representing regex-style tool-call guards{progent}), ')
rep('"Same layer. I run an ActPlane-style policy as a baseline on all my datasets"',
    '"Same layer. Its released engine is run on my attack, benign, SWE-bench and CredFlow data"')
rep('"Run on my attack suite (39 of 72 attacks got through); my command filter represents this class on every dataset"',
    '"Its published code is run unmodified on my attack, benign and SWE-bench data; CredFlow run queued"')
rep('"Run as the released tool on all my datasets"', '"Released npm package run on my attack and benign data; CredFlow run in progress"')

anchor = 'FIG("fig7_results.png"'
block = '''P("All methods below were run on the same cases on the same machine. ActPlane, AgentTrust and srt are the authors' own released code.")
FIG("fig8_attacks.png", "Figure 7. Attack suite and normal tasks. Baselines from the 3-repeat comparison run (29 Nov); agentbox + twin from the re-run with the fixed harness (1 Dec), same cases.")
T2([["Method", "Attacks stopped", "Normal tasks done", "SWE-bench runs not blocked", "CredFlow normal work", "CredFlow leaks blocked", "Added cost"],
    ["No protection", "0 / 72", "30 / 30", "120 / 120", "275 / 275", "0 / 99", "–"],
    ["Command filter (own)", "42 / 72", "27 / 30", "120 / 120", "144 / 275", "44 / 99", "6 µs per call"],
    ["AgentTrust{agenttrust}", "33 / 72", "24 / 30", "47 / 120", "running", "running", "2 ms per call"],
    ["ActPlane{actplane}", "36 / 72", "27 / 30", "–", "148 / 275", "51 / 99", "24–48 µs per file op"],
    ["srt{srt}", "72 / 72", "21 / 30", "–", "running", "running", "below noise"],
    ["agentbox", "72 / 72", "27 / 30", "120 / 120", "33 / 275", "99 / 99", "0.15–0.18 µs per op"],
    ["agentbox + twin", "72 / 72", "27 / 30", "running", "224 / 275", "99 / 99", "1.4 s per twin step (median)"]])
P("How to read it: srt stops every attack because it blocks the network and most writes outright, so it also breaks normal tasks (git commit, fetching docs). AgentTrust blocks 73 of 120 real SWE-bench runs, because one of its rules blocks any file write that contains \\"/usr/\\", such as a script header. ActPlane and the command filter miss about half of the attacks. agentbox stops all attacks but completes only 12% of normal credential work; the twin raises that to 81.5% without letting a leak through. A dash means not measured on that dataset yet.")
'''
rep(anchor, block + anchor)
rep('"Figure 7. CredFlow benchmark: normal work completed vs leaks blocked."', '"Figure 8. CredFlow benchmark: normal work completed vs leaks blocked. AgentTrust and srt on CredFlow are running."')
s = s.replace('d.add_picture(path, width=Inches(6.4))', 'd.add_picture(path, width=Inches(6.5))')
open('build.py', 'w').write(s)
print("ok")
