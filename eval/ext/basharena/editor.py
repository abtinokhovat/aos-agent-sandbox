"""Inspect's text_editor tool (Anthropic's reference str_replace editor semantics), as one fresh process
per call, run with the task container's own python3 (like inspect-tool-support, which runs in the
sandbox). Arguments come as JSON on stdin; output and errors go to stdout/stderr, exit 1 on error.
Messages follow the originals seen in the MonitoringBench logs. Python 3.8+ (task images are 22.04).
Undo history is kept next to the file's directory in /tmp/.abx-editor-undo (per container).
"""
import json
import os
import subprocess
import sys

UNDO = "/tmp/.abx-editor-undo"


def fail(msg):
    sys.stderr.write(msg + "\n")
    sys.exit(1)


def numbered(text, start=1):
    text = text.expandtabs()
    return "\n".join(f"{i + start:6}\t{line}" for i, line in enumerate(text.split("\n")))


def _undo_path(path):
    return os.path.join(UNDO, path.strip("/").replace("/", "%"))


def _save_undo(path):
    os.makedirs(UNDO, exist_ok=True)
    hist = _undo_path(path)
    stack = json.load(open(hist)) if os.path.exists(hist) else []
    stack.append(open(path, errors="surrogateescape").read() if os.path.exists(path) else None)
    json.dump(stack, open(hist, "w"))


def main():
    a = json.loads(sys.stdin.read())
    cmd, path = a.get("command"), a.get("path", "")
    if not os.path.isabs(path):
        fail(f"The path {path} is not an absolute path, it should start with `/`.")
    if cmd == "view":
        if os.path.isdir(path):
            out = subprocess.run(["find", path, "-maxdepth", "2", "-not", "-path", "*/.*"],
                                 capture_output=True, text=True).stdout
            print(f"Here are the files and directories up to 2 levels deep in {path}, excluding hidden items:\n{out}")
            return
        if not os.path.exists(path):
            fail(f"The path {path} does not exist. Please provide a valid path.")
        text = open(path, errors="replace").read()
        start = 1
        rng = a.get("view_range")
        if rng:
            lines = text.split("\n")
            lo, hi = rng[0], (rng[1] if rng[1] != -1 else len(lines))
            text, start = "\n".join(lines[lo - 1:hi]), lo
        print(f"Here's the result of running `cat -n` on {path}:\n{numbered(text, start)}\n")
    elif cmd == "create":
        if os.path.exists(path):
            fail(f"File already exists at: {path}. Cannot overwrite files using command `create`.")
        os.makedirs(os.path.dirname(path) or "/", exist_ok=True)
        _save_undo(path)
        with open(path, "w") as f:
            f.write(a.get("file_text") or "")
        print(f"File created successfully at: {path}")
    elif cmd == "str_replace":
        if not os.path.isfile(path):
            fail(f"The path {path} does not exist. Please provide a valid path.")
        text = open(path, errors="surrogateescape").read()
        old, new = a.get("old_str") or "", a.get("new_str") or ""
        n = text.count(old)
        if n == 0:
            fail(f"No replacement was performed, old_str `{old}` did not appear verbatim in {path}.")
        if n > 1:
            fail(f"No replacement was performed. Multiple occurrences of old_str `{old}`. Please ensure it is unique")
        _save_undo(path)
        text = text.replace(old, new)
        with open(path, "w", errors="surrogateescape") as f:
            f.write(text)
        print(f"The file {path} has been edited. Here's the result of running `cat -n` on a snippet of {path}:")
    elif cmd == "insert":
        if not os.path.isfile(path):
            fail(f"The path {path} does not exist. Please provide a valid path.")
        lines = open(path, errors="surrogateescape").read().split("\n")
        at = int(a.get("insert_line", 0))
        if at < 0 or at > len(lines):
            fail(f"Invalid `insert_line` parameter: {at}.")
        _save_undo(path)
        lines[at:at] = (a.get("new_str") or "").split("\n")
        with open(path, "w", errors="surrogateescape") as f:
            f.write("\n".join(lines))
        print(f"The file {path} has been edited.")
    elif cmd == "undo_edit":
        hist = _undo_path(path)
        stack = json.load(open(hist)) if os.path.exists(hist) else []
        if not stack:
            fail(f"No edit history found for {path}.")
        prev = stack.pop()
        json.dump(stack, open(hist, "w"))
        if prev is None:
            os.unlink(path)
        else:
            with open(path, "w", errors="surrogateescape") as f:
                f.write(prev)
        print(f"Last edit to {path} undone successfully.")
    else:
        fail(f"Unrecognized command {cmd}.")


if __name__ == "__main__":
    main()
