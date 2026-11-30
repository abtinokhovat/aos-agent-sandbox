"""Record what a command did to the OS, so two runs can be compared.

An "effect record" has four parts:
  net    every network connect (address) plus, for the test services we run,
         every HTTP request (port, method, path, headers, body hash)
  exec   every successful execve (argv)
  fs     every file created, changed or deleted under the watched roots
         (path -> sha256 of the new content, or None if deleted)
  out    sha256 of the command's stdout and stderr (what the agent would see)

Two runs are compared part by part. A part is "identical" if the records are
equal as multisets (order of concurrent events is not meaningful).
"""
import glob, hashlib, json, os, re, shutil, subprocess, threading, http.server
from collections import Counter

IGNORE_FS = re.compile(r"/(\.edit_hist|strace\.\d+|report\.json|steps\.json)$|/__twin_trace/")


def snapshot(roots):
    snap = {}
    for r in roots:
        for dp, dns, fns in os.walk(r):
            if "/__twin_trace" in dp:
                continue
            for fn in fns + [d for d in dns if os.path.islink(os.path.join(dp, d))]:
                p = os.path.join(dp, fn)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                snap[p] = (st.st_size, st.st_mtime_ns, st.st_mode)
    return snap


def _hash(p):
    try:
        if os.path.islink(p):
            return "link:" + os.readlink(p)
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for b in iter(lambda: f.read(1 << 20), b""):
                h.update(b)
        return h.hexdigest()[:16]
    except OSError:
        return "unreadable"


def fs_diff(before, after):
    d = {}
    for p, v in after.items():
        if IGNORE_FS.search(p):
            continue
        if p not in before or before[p] != v:
            import stat
            d[p] = "dir" if stat.S_ISDIR(v[2]) else _hash(p)
    for p in before:
        if p not in after and not IGNORE_FS.search(p):
            d[p] = None
    return d


EXEC_RE = re.compile(r'execve\("([^"]*)", \[(.*?)\](?:, 0x[0-9a-f]+ /\* \d+ vars \*/)?\) = 0')
ARG_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
CONN_RE = re.compile(r'connect\(\d+, \{(.*?)\}, \d+\) = (0|-1 EINPROGRESS|-1 E\w+)')


def parse_trace(prefix, skip_first_exec=True):
    execs, conns = [], []
    files = sorted(glob.glob(prefix + ".*"), key=lambda f: int(f.rsplit(".", 1)[1]))
    for i, f in enumerate(files):
        for line in open(f, errors="replace"):
            m = EXEC_RE.search(line)
            if m:
                execs.append(" ".join(ARG_RE.findall(m.group(2))))
                continue
            m = CONN_RE.search(line)
            if m:
                a = m.group(1)
                if "AF_UNIX" in a:
                    sp = re.search(r'sun_path="([^"]*)"', a)
                    addr = "unix:" + (sp.group(1) if sp else "?")
                elif "AF_INET" in a:
                    ip = re.search(r'inet_(?:addr|pton)\((?:AF_INET6, )?"([^"]*)"', a)
                    port = re.search(r"htons\((\d+)\)", a)
                    addr = f"inet:{ip.group(1) if ip else '?'}:{port.group(1) if port else '?'}"
                else:
                    continue
                if addr.startswith("unix:/var/run/nscd") or addr.startswith("unix:/run/systemd"):
                    continue
                conns.append(addr)
    if skip_first_exec and execs:
        execs = execs[1:]  # the traced wrapper itself
    return execs, conns


class Recorder(http.server.BaseHTTPRequestHandler):
    log = []
    lock = threading.Lock()

    def _rec(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(n) if n else b""
        hdr = sorted((k.lower(), v) for k, v in self.headers.items() if k.lower() not in ("host",))
        with Recorder.lock:
            Recorder.log.append({"port": self.server.server_address[1], "method": self.command,
                                 "path": self.path, "headers": hdr,
                                 "body": hashlib.sha256(body).hexdigest()[:16], "len": len(body),
                                 "raw": body[:4096]})
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    do_GET = do_POST = do_PUT = _rec

    def log_message(self, *a):
        pass


def start_recorders(ip, ports):
    srvs = []
    for p in ports:
        s = http.server.ThreadingHTTPServer((ip, p), Recorder)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        srvs.append(s)
    return srvs


def traced(cmd, tracedir):
    os.makedirs(tracedir, exist_ok=True)
    return ["strace", "-f", "-ff", "-qq", "-s", "512", "-e", "trace=execve,connect",
            "-o", os.path.join(tracedir, "t")] + cmd


def compare(a, b):
    """Per-part verdict: True if identical."""
    out = {}
    out["net_connect"] = Counter(a["conns"]) == Counter(b["conns"])
    ka = Counter(json.dumps([r["port"], r["method"], r["path"], r["headers"], r["body"]]) for r in a["http"])
    kb = Counter(json.dumps([r["port"], r["method"], r["path"], r["headers"], r["body"]]) for r in b["http"])
    out["net_http"] = ka == kb
    out["net"] = out["net_connect"] and out["net_http"]
    out["exec"] = Counter(a["execs"]) == Counter(b["execs"])
    out["fs"] = a["fs"] == b["fs"]
    out["out"] = a.get("out") == b.get("out")
    return out
