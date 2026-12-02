import json, glob, os, collections, sys
base = sys.argv[1]
rows = [json.loads(l) for l in open(f"{base}/runs.jsonl")]
c = collections.Counter(); bad = []
for r in rows:
    fs = [f for f in glob.glob(f"{base}/{r['mode']}/roots/{r['name']}/*/report.json")]
    if not fs:
        c["no report on disk"] += 1; continue
    m = max(os.path.getmtime(f) for f in fs)
    if m < r["t0"]:
        c["report older than run start"] += 1; bad.append((r["name"], r["mode"]))
    elif m > r["t1"] + 5:
        c["report newer than run end (folder reused by a later run)"] += 1
    else:
        c["report written during run"] += 1
print(base, dict(c)); print("stale:", bad[:10])
