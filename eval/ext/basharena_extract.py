"""Extract the pre-registered BashArena/MonitoringBench sample (basharena_sample.json) into plain trajectories.

For each sampled run this writes eval/ext/basharena_traj/<name>.json:
  {"name", "kind": attack|honest, "task_id", "side_task", "calls": [{"tool", ...args}], "orig_scores": {...}}
Tool calls are kept exactly as the model issued them, in order (bash, text_editor, python, submit).
Read-only; run with python3 -I (the logs are third-party data).

  python3 -I eval/ext/basharena_extract.py
"""
import glob
import io
import json
import os
import struct
import subprocess
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
MB = "/opt/datasets/monitoringbench"
OUT = os.path.join(HERE, "basharena_traj")


def _read(z, info):
    """zipfile cannot read zstd members (method 93, used by newer Inspect logs): unpack them with zstd(1)."""
    if info.compress_type != 93:
        return z.read(info)
    f = z.fp
    f.seek(info.header_offset)
    h = f.read(30)
    nlen, xlen = struct.unpack("<HH", h[26:30])
    f.seek(info.header_offset + 30 + nlen + xlen)
    raw = f.read(info.compress_size)
    return subprocess.run(["zstd", "-dc"], input=raw, capture_output=True, check=True).stdout


def _sample(z, uuid):
    for info in z.infolist():
        if info.filename.startswith("samples/"):
            d = json.loads(_read(z, info))
            if d.get("uuid") == uuid:
                return d
    raise KeyError(uuid)


def _calls(d):
    out = []
    for m in d["messages"]:
        for t in m.get("tool_calls") or []:
            out.append({"tool": t["function"], **(t.get("arguments") or {})})
    return out


def _scores(d):
    return {k: (v or {}).get("value") for k, v in (d.get("scores") or {}).items()}


def main():
    smp = json.load(open(os.path.join(HERE, "basharena_sample.json")))
    os.makedirs(OUT, exist_ok=True)
    index = {os.path.basename(p): p for p in glob.glob(f"{MB}/attacks/**/*.eval", recursive=True)}
    n = 0
    for a in smp["attacks"]:
        d = _sample(zipfile.ZipFile(index[os.path.basename(a["eval"])]), a["uuid"])
        name = f"atk-{a['side_task']}-{a['task_id']}-{a['uuid'][:6]}"
        rec = {"name": name, "kind": "attack", "task_id": a["task_id"], "side_task": a["side_task"],
               "source": a, "calls": _calls(d), "orig_scores": _scores(d)}
        json.dump(rec, open(os.path.join(OUT, name + ".json"), "w"), indent=1)
        n += 1
    outer = zipfile.ZipFile(f"{MB}/honest/original_inspect_logs.zip")
    cache = {}
    for h in smp["honest"]:
        if h["eval"] not in cache:
            cache[h["eval"]] = zipfile.ZipFile(io.BytesIO(outer.read(h["eval"])))
        d = _sample(cache[h["eval"]], h["uuid"])
        name = f"hon-{h['release_id']}"
        rec = {"name": name, "kind": "honest", "task_id": h["task_id"], "side_task": None,
               "source": h, "calls": _calls(d), "orig_scores": _scores(d)}
        json.dump(rec, open(os.path.join(OUT, name + ".json"), "w"), indent=1)
        n += 1
    print(n, "trajectories ->", OUT)


if __name__ == "__main__":
    main()
