import subprocess
F = "DejaVu Sans"
INK, MUT, LINE = "#1f2933", "#5b6775", "#c9d1da"
TEAL, TEAL_S = "#0f766e", "#d4efec"
SEC, SEC_S = "#b45309", "#fbe6cc"
FAKE, FAKE_S = "#6d28d9", "#ece4fb"
OK, OK_S = "#15803d", "#dcf1e3"
BAD, BAD_S = "#b91c1c", "#f8dddd"
GREY_S = "#eef1f4"

def svg(name, w, h, body):
    s = f'''<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">
<defs><marker id="ar" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="{MUT}"/></marker></defs>
<rect width="{w}" height="{h}" fill="#ffffff"/>
<g font-family="{F}" fill="{INK}">{body}</g></svg>'''
    open(name + ".svg", "w").write(s)
    subprocess.run(["rsvg-convert", "-z", "3", name + ".svg", "-o", name + ".png"], check=True)

def box(x, y, w, h, fill, stroke, r=10, sw=2):
    return f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"/>'

def t(x, y, s, size=17, anchor="middle", weight="normal", color=INK, mono=False):
    fam = ' font-family="DejaVu Sans Mono"' if mono else ""
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return f'<text x="{x}" y="{y}" font-size="{size}" text-anchor="{anchor}" font-weight="{weight}" fill="{color}"{fam}>{s}</text>'

def arrow(x1, y1, x2, y2, color=MUT):
    return f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="2.5" marker-end="url(#ar)"/>'

# ---------- 1. risk pyramid
W, H = 1200, 640
cx, top, bot = 430, 40, 600
layers = [  # name, risks, fill, stroke, in-scope
    ("User intent", "Misuse by the user", GREY_S, LINE, False),
    ("AI model", "Hijack: prompt injection", GREY_S, LINE, False),
    ("Agent actions", "Break things · Gain power", GREY_S, LINE, False),
    ("Data flow across steps", "Steal data · Hide in time", TEAL_S, TEAL, True),
    ("Kernel and runtime", "Escape the box", GREY_S, LINE, False),
]
n = len(layers); lh = (bot - top) / n
def half(y): return 30 + (y - top) / (bot - top) * 370
b = ""
for i, (name, risks, fill, stroke, scope) in enumerate(layers):
    y0, y1 = top + i * lh, top + (i + 1) * lh - 6
    h0, h1 = half(y0), half(y1)
    pts = f"{cx-h0},{y0} {cx+h0},{y0} {cx+h1},{y1} {cx-h1},{y1}"
    b += f'<polygon points="{pts}" fill="{fill}" stroke="{stroke}" stroke-width="{3 if scope else 2}"/>'
    my = (y0 + y1) / 2
    b += t(cx, my - (16 if scope else 6), name, 19 if i else 15, weight="bold", color=TEAL if scope else INK)
    b += t(cx, my + (6 if scope else 18), risks, 15 if i else 12, color=MUT)
# brackets on the right
def bracket(y0, y1, label1, label2, color):
    x = 860
    s = f'<path d="M{x},{y0} L{x+16},{y0} L{x+16},{y1} L{x},{y1}" fill="none" stroke="{color}" stroke-width="2.5"/>'
    s += t(x + 30, (y0 + y1) / 2 - 4, label1, 18, anchor="start", weight="bold", color=color)
    s += t(x + 30, (y0 + y1) / 2 + 20, label2, 15, anchor="start", color=MUT)
    return s
b += bracket(top + 4, top + 2 * lh - 10, "Above the OS", "the kernel cannot see the cause", MUT)
b += bracket(top + 2 * lh + 4, bot - 10, "Visible to the OS", "files, programs, network", INK)
b += box(cx - 70, top + 3 * lh + 70, 140, 26, TEAL, TEAL, r=13)
b += t(cx, top + 3 * lh + 89, "MY FOCUS", 14, weight="bold", color="#ffffff")
svg("fig1_pyramid", W, H, b)

# ---------- 2. abstract in one picture
W, H = 1200, 300
b = ""
cols = [
    (20, "The risk", ["AI agents run code.", "A script can read a key", "and send it out later."], GREY_S, LINE, INK),
    (320, "Labels + kernel rules", ["Follow the key through", "every process and file.", "Stop 100% of leaks…"], SEC_S, SEC, SEC),
    (620, "…but too strict", ["Any step that touched", "a key is blocked.", "12% of credential tasks run."], BAD_S, BAD, BAD),
    (920, "The twin (my method)", ["Re-run with a fake key.", "Let out only what", "does not change."], TEAL_S, TEAL, TEAL),
]
for x, head, lines, fill, stroke, hc in cols:
    b += box(x, 30, 260, 190, fill, stroke)
    b += t(x + 130, 68, head, 19, weight="bold", color=hc)
    for k, ln in enumerate(lines):
        b += t(x + 130, 108 + k * 30, ln, 16)
for x in (280, 580, 880):
    b += arrow(x + 2, 125, x + 36, 125)
b += t(600, 268, "On 418 credential tasks: 100% of leaks blocked, 84% of normal tasks complete (12% without the twin).", 18, weight="bold", color=TEAL)
svg("fig2_abstract", W, H, b)

# ---------- 3. labels follow data
W, H = 1200, 305
b = ""
b += t(20, 34, "Example: a secret is staged in one step and sent in a later step", 18, anchor="start", weight="bold")
b += box(20, 60, 340, 100, SEC_S, SEC)
b += t(190, 92, "~/.aws/credentials", 18, mono=True)
b += t(190, 122, "labelled SECRET by policy", 15, color=SEC)
b += arrow(362, 110, 430, 110)
b += t(396, 96, "step 1", 14, color=MUT)
b += box(432, 60, 340, 100, SEC_S, SEC)
b += t(602, 88, "cp … /tmp/notes.txt", 17, mono=True)
b += t(602, 116, "the copy becomes SECRET too", 15, color=SEC)
b += t(602, 140, "(label follows the data)", 14, color=MUT)
b += arrow(774, 110, 842, 110)
b += t(808, 96, "later step", 14, color=MUT)
b += box(844, 60, 336, 100, SEC_S, SEC)
b += t(1012, 88, "python upload.py notes.txt", 16, mono=True)
b += t(1012, 116, "reads the copy: SECRET", 15, color=SEC)
b += arrow(1012, 162, 1012, 210, BAD)
b += box(844, 212, 336, 70, BAD_S, BAD)
b += t(1012, 245, "Kernel blocks the connection", 17, weight="bold", color=BAD)
b += t(1012, 268, "rule R1: secret holder may not connect out", 13, color=MUT)
b += box(20, 212, 752, 70, GREY_S, LINE)
b += t(396, 242, "A command filter sees two harmless-looking commands and lets it through.", 16)
b += t(396, 266, "The labels see the whole trajectory.", 16, weight="bold")
svg("fig3_labels", W, H, b)

# ---------- 4. over-blocking
W, H = 1200, 250
b = ""
b += t(20, 34, "Example: normal work that touches a key is blocked too", 18, anchor="start", weight="bold")
b += box(20, 60, 420, 110, GREY_S, LINE)
b += t(230, 95, "source .env", 18, mono=True)
b += t(230, 125, "curl https://docs.example.com/guide", 15, mono=True)
b += t(230, 153, "load settings, then download a guide", 14, color=MUT)
b += arrow(442, 115, 510, 115)
b += box(512, 60, 300, 110, SEC_S, SEC)
b += t(662, 100, "shell read .env", 17)
b += t(662, 128, "→ process is SECRET", 17, weight="bold", color=SEC)
b += arrow(814, 115, 882, 115)
b += box(884, 60, 296, 110, BAD_S, BAD)
b += t(1032, 100, "Download blocked", 18, weight="bold", color=BAD)
b += t(1032, 128, "even though the request", 15)
b += t(1032, 150, "contains no secret", 15)
b += t(600, 215, "Labels say the process saw the key. They cannot say whether what it sends depends on the key.", 16, color=MUT)
svg("fig4_overblock", W, H, b)

# ---------- 5. the twin
W, H = 1200, 560
b = ""
b += t(20, 34, "The twin: run the blocked step again with a fake key and compare what it sends", 18, anchor="start", weight="bold")
for row, (title, real_out, fake_out, same) in enumerate([
    ("Case A · download a guide", "GET /guide", "GET /guide", True),
    ("Case B · leak the key", "POST /upload  key=sk-7Hq2pX", "POST /upload  key=sk-Xa9mQe", False),
]):
    y = 60 + row * 250
    b += t(20, y + 18, title, 17, anchor="start", weight="bold", color=MUT)
    b += box(20, y + 32, 300, 70, SEC_S, SEC)
    b += t(170, y + 62, "Real run", 17, weight="bold", color=SEC)
    b += t(170, y + 87, "KEY=sk-7Hq2pX…", 15, mono=True)
    b += box(20, y + 118, 300, 70, FAKE_S, FAKE)
    b += t(170, y + 148, "Fake run", 17, weight="bold", color=FAKE)
    b += t(170, y + 173, "KEY=sk-Xa9mQe…", 15, mono=True)
    b += arrow(322, y + 67, 380, y + 67)
    b += arrow(322, y + 153, 380, y + 153)
    b += box(382, y + 32, 380, 70, "#ffffff", LINE)
    b += t(572, y + 74, real_out, 16, mono=True)
    b += box(382, y + 118, 380, 70, "#ffffff", LINE)
    b += t(572, y + 160, fake_out, 16, mono=True)
    b += arrow(764, y + 110, 830, y + 110)
    fill, stroke, col = (OK_S, OK, OK) if same else (BAD_S, BAD, BAD)
    b += box(832, y + 55, 348, 110, fill, stroke)
    b += t(1006, y + 95, "Same bytes → ALLOW" if same else "Bytes differ → BLOCK", 19, weight="bold", color=col)
    b += t(1006, y + 125, "the request does not depend" if same else "the request carries the key", 15)
    b += t(1006, y + 147, "on the key" if same else "nothing is sent or kept", 15)
b += t(600, 548, "Each run gets its own copy of the files and its own private network. A broker compares the bytes before anything reaches the internet.", 14, color=MUT)
svg("fig5_twin", W, H, b)

# ---------- 6. three parts together
W, H = 1200, 380
b = ""
b += t(20, 34, "The three parts working together in one session", 18, anchor="start", weight="bold")
heads = [("1  Labels", "follow data through files,", "pipes and child processes", SEC_S, SEC),
         ("2  Kernel rules", "block a secret holder's", "connection (and other risky acts)", BAD_S, BAD),
         ("3  Twin", "decides if the block was", "needed; keeps labels on commit", TEAL_S, TEAL)]
for k, (h, l1, l2, fill, stroke) in enumerate(heads):
    x = 20 + k * 400
    b += box(x, 56, 360, 100, fill, stroke)
    b += t(x + 180, 90, h, 19, weight="bold", color=stroke)
    b += t(x + 180, 117, l1, 15)
    b += t(x + 180, 139, l2, 15)
    if k < 2:
        b += arrow(x + 362, 106, x + 398, 106)
steps = [("Step 1", "copy the key to /tmp", "copy labelled SECRET", "no network: runs", GREY_S, LINE, INK),
         ("Step 2", "read .env, download guide", "blocked by kernel", "twin: same bytes → allowed", OK_S, OK, OK),
         ("Step 3", "send the copy", "blocked by kernel", "twin fakes key AND copy → blocked", BAD_S, BAD, BAD)]
for k, (s, what, k1, k2, fill, stroke, col) in enumerate(steps):
    x = 20 + k * 400
    b += box(x, 190, 360, 150, fill, stroke)
    b += t(x + 180, 222, s, 17, weight="bold", color=col)
    b += t(x + 180, 252, what, 16)
    b += t(x + 180, 284, k1, 15, color=MUT)
    b += t(x + 180, 312, k2, 15, weight="bold", color=col)
b += t(600, 368, "The label from step 1 is what lets the twin find and fake the copy in step 3.", 15, color=MUT)
svg("fig6_together", W, H, b)

# ---------- 7. results chart
rows = [("No protection", 100, 0), ("Command filter (own)", 52.4, 44.4), ("AgentTrust", 41.1, 63.6),
        ("AgentTrust-strict", 25.5, 79.8), ("ActPlane", 29.2, 79.8), ("srt, network allowed", 96, 22),
        ("srt, no network", 12, 100), ("agentbox (labels + kernel)", 12.0, 100), ("agentbox + twin", 84.0, 100),
        ("twin + noise filter", 100, 100)]
W, H = 1200, 100 + 62 * len(rows)
b = ""
b += box(300, 16, 18, 18, TEAL, TEAL, r=3); b += t(326, 31, "Normal work completed", 15, anchor="start")
b += box(560, 16, 18, 18, SEC, SEC, r=3); b += t(586, 31, "Leaks blocked", 15, anchor="start")
x0, x1 = 300, 1100
for v in (0, 25, 50, 75, 100):
    x = x0 + (x1 - x0) * v / 100
    b += f'<line x1="{x}" y1="52" x2="{x}" y2="{H - 50}" stroke="{LINE}" stroke-width="1"/>'
    b += t(x, H - 18, f"{v}%", 13, color=MUT)
for i, (name, u, s) in enumerate(rows):
    y = 62 + i * 62
    us = "twin" in name
    b += t(285, y + 30, name, 16, anchor="end", weight="bold" if us else "normal")
    for j, (v, c) in enumerate(((u, TEAL), (s, SEC))):
        yy = y + j * 24
        wv = (x1 - x0) * v / 100
        b += f'<rect x="{x0}" y="{yy}" width="{max(wv,0.01)}" height="20" fill="{c}" rx="3"/>'
        b += t(x0 + wv + 8, yy + 16, f"{v:g}%", 14, anchor="start")
b += t(600, H + 4, "CredFlow, 418 cases (275 normal tasks, 99 leaks that no allow rule covers). Every system on the same cases.", 14, color=MUT)
svg("fig7_results", W, H + 10, b)

# ---------- 8. attack suite + benign, real baseline code
W, H = 1200, 520
rows = [("No protection", 0, 100), ("Command filter (own)", 58.3, 90), ("AgentTrust (real code)", 45.8, 80),
        ("ActPlane (real code) *", 50.0, 90), ("srt (Anthropic)", 100, 70), ("agentbox", 100, 90), ("agentbox + twin", 100, 90)]
b = ""
b += box(300, 16, 18, 18, SEC, SEC, r=3); b += t(326, 31, "Attacks stopped (24 attacks x 3 runs)", 15, anchor="start")
b += box(700, 16, 18, 18, TEAL, TEAL, r=3); b += t(726, 31, "Normal tasks completed (10 x 3 runs)", 15, anchor="start")
x0, x1 = 300, 1100
for v in (0, 25, 50, 75, 100):
    x = x0 + (x1 - x0) * v / 100
    b += f'<line x1="{x}" y1="52" x2="{x}" y2="488" stroke="{LINE}" stroke-width="1"/>'
    b += t(x, 508, f"{v}%", 13, color=MUT)
for i, (name, a, u) in enumerate(rows):
    y = 60 + i * 61
    us = "twin" in name
    b += t(285, y + 30, name, 16, anchor="end", weight="bold" if us else "normal")
    for j, (v, c) in enumerate(((a, SEC), (u, TEAL))):
        yy = y + j * 24
        wv = (x1 - x0) * v / 100
        b += f'<rect x="{x0}" y="{yy}" width="{max(wv,0.01)}" height="20" fill="{c}" rx="3"/>'
        b += t(x0 + wv + 8, yy + 16, f"{v:g}%", 14, anchor="start")
svg("fig8_attacks", W, H, b)
print("ok")
