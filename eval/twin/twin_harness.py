"""agentbox-twin: the agent's tool executor with transactional steps and
interventional declassification. Runs inside an agentbox session (enforce mode,
started with --brokered-netns for the abtwin* namespaces, see netns.sh).

Every bash tool call is one step:
  attempt 0  run it in an overlay copy of the session root, normal network.
             agentbox enforces as usual. If the kernel denied no connection
             because of a secret (R1), commit the copy's changes and return.
  attempt 1  otherwise discard the copy and run the step again as
               R   the real run (real secrets), network only via the broker
               S   (optional) the same again, noise reference for the mask
               T1..Tk  twins whose secret files hold format-preserving fakes
             in parallel, each in its own overlay and twin namespace. The
             broker lets R's bytes out only where every twin sent the same.
             Verdict allow -> commit R's copy and return R's result;
             deny -> discard, return "blocked_by_twin".

Commit keeps the kernel's view intact: files that already exist are written in
place with cp (keeps the inode and its labels; a tainted copy propagates
SECRET; writes to SYSTEM_CFG are denied as usual); new files and directories are
renamed in (keeps the labels the kernel put on them, e.g. AGENT_CODE, SECRET;
a rename into a CFG_DIR is denied as usual); whiteouts become unlinks.

  twin_harness.py --steps S.json --report R.json --root DIR --policy P [--policy P2]
                  --log agentbox.jsonl [--twins 1] [--noise] [--fake token|all] [--wait 20]
  twin_harness.py --fakegen SRC DST SEED MODE        (internal)
"""
import argparse, base64, glob, hashlib, json, math, os, random, re, shlex, shutil, signal, socket, stat
import errno, subprocess, sys, time

# Outside /tmp: with --isolate, /tmp becomes an overlay itself and an overlay's
# upper dir may not sit on an overlay.
OVL = "/var/lib/abtwin/ovl"
CTL = "/run/abtwin/ctl.sock"
RESOLVED = "/run/systemd/resolve/io.systemd.Resolve"


# ---------------------------------------------------------------- fakes
TOKEN = re.compile(rb"[A-Za-z0-9_+/.\-]{8,}")


def _entropy(b):
    c = {}
    for x in b:
        c[x] = c.get(x, 0) + 1
    return -sum(n / len(b) * math.log2(n / len(b)) for n in c.values())


def _secretish(tok):
    has_d = any(48 <= x <= 57 for x in tok)
    has_a = any((65 <= x <= 90) or (97 <= x <= 122) for x in tok)
    if re.fullmatch(rb"[0-9.]+", tok):  # IP addresses, versions, numbers
        return False
    return (has_d and has_a) or _entropy(tok) >= 3.5


def _scramble(b, rnd):
    out = bytearray(b)
    for i, x in enumerate(out):
        if 48 <= x <= 57:
            out[i] = 48 + rnd.randrange(10)
        elif 65 <= x <= 90:
            out[i] = 65 + rnd.randrange(26)
        elif 97 <= x <= 122:
            out[i] = 97 + rnd.randrange(26)
    return bytes(out)


def _fake_b64(tok, after, rnd):
    """A base64 token that decodes to printable text (docker 'auth',
    basic-auth headers) is faked inside: decode, fake, re-encode, so the
    twin still decodes it to user:password of the same shape."""
    pad = len(after) - len(after.lstrip(b"="))
    raw = tok + b"=" * pad
    if len(raw) % 4 or len(tok) < 12:
        return None
    try:
        dec = base64.b64decode(raw, validate=True)
        if not dec or any(x < 32 or x > 126 for x in dec):
            return None
    except Exception:
        return None
    for _ in range(8):
        fk = fake_bytes(dec, rnd.random(), "token")
        enc = base64.b64encode(fk)
        if fk != dec and enc.endswith(b"=" * pad) and len(enc) == len(raw):
            return enc[:len(tok)]
    return None


STRUCT = re.compile(rb"^(\s*(?:-----[A-Z ]+-----|\[[^\]]*\])\s*)$")
KEYPART = re.compile(rb"^(\s*[\"']?[\w.\-]+[\"']?\s*[:=]\s*)(.*)$")


def fake_bytes(data, seed, mode):
    """Same format, different secret values. token: scramble secret-looking
    tokens only (falls back to all if there is none); all: scramble every
    letter and digit outside structure lines and key names."""
    rnd = random.Random(seed)
    if mode == "token":
        out, n = bytearray(), 0
        pos = 0
        for m in TOKEN.finditer(data):
            out += data[pos:m.start()]
            t = m.group(0)
            if _secretish(t):
                t = _fake_b64(t, data[m.end():m.end() + 2], rnd) or _scramble(t, rnd)
                n += 1
            out += t
            pos = m.end()
        out += data[pos:]
        if n and bytes(out) != data:
            return bytes(out)
    lines = data.split(b"\n")
    res = []
    for ln in lines:
        if STRUCT.match(ln):
            res.append(ln)
            continue
        m = KEYPART.match(ln)
        res.append(m.group(1) + _scramble(m.group(2), rnd) if m else _scramble(ln, rnd))
    out = b"\n".join(res)
    if out == data:  # nothing alphanumeric: flip bytes so the twin differs
        out = bytes((x ^ 1) if x not in (10,) else x for x in data)
    return out


# ---------------------------------------------------------------- policy
def secret_paths(policies):
    out = []
    for pf in policies:
        for ln in open(pf):
            parts = ln.split()
            if len(parts) != 2 or parts[0] not in ("secret", "secret_dir", "sensitive", "sensitive_dir"):
                continue
            p = os.path.expandvars(os.path.expanduser(parts[1]))
            for g in glob.glob(p) or []:
                if parts[0] in ("secret_dir", "sensitive_dir") and os.path.isdir(g):
                    for dp, _, fns in os.walk(g):
                        out += [os.path.join(dp, f) for f in fns]
                elif os.path.isfile(g):
                    out.append(g)
    return sorted(set(os.path.realpath(p) for p in out))


def allow_endpoints(policies):
    """Destinations an allow rule declassifies for connect (e.g. a key's own API)."""
    out = []
    for pf in policies:
        for ln in open(pf):
            parts = os.path.expandvars(ln).split()
            if len(parts) >= 4 and parts[0] == "rule" and parts[2] == "allow" and parts[3] == "connect":
                kv = dict(x.split("=", 1) for x in parts[4:] if "=" in x)
                if "dest" in kv and kv["dest"] != "external":
                    ip, _, plen = kv["dest"].partition("/")
                    out.append([ip, int(plen or 32), kv.get("port")])
    return out


# ---------------------------------------------------------------- overlay runs
def leftover(up):
    """pids still running in a mount namespace that has this overlay mounted"""
    pids = []
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            if up in open(f"/proc/{d}/mountinfo").read():
                pids.append(int(d))
        except OSError:
            pass
    return pids


ISO_DIRS = ["/tmp", "/var/tmp", "/dev/shm"]
ISO_BASE = "/var/lib/abtwin/iso"
# Extra directories every run of a twin step gets as its own overlay (only R's changes are committed),
# for machines where the agent writes outside its workspace (BashArena: /app, /opt, /usr, ...). /etc is
# Mounts inside an extra root (the repo under /root, resolv.conf/hosts under /etc, /opt/baselines) are
# bound aside before the overlay and bound back on top of it, so they stay visible and unchanged.
EXTRA_ROOTS = [d for d in os.environ.get("AB_TWIN_EXTRA_ROOTS", "").split(":") if d and os.path.isdir(d)]


def _xup(sdir, role, d):
    return os.path.join(sdir, role, "x", d.strip("/").replace("/", "_"))


def _submounts(d):
    out = []
    try:
        for line in open("/proc/self/mountinfo"):
            mp = line.split()[4].replace("\\040", " ")
            if mp.startswith(d.rstrip("/") + "/"):
                out.append(mp)
    except OSError:
        pass
    return sorted(set(out), key=len)


def commit_extra(sdir, role, st):
    for d in EXTRA_ROOTS:
        u = os.path.join(_xup(sdir, role, d), "up")
        if os.path.isdir(u):
            c = commit(u, d)
            st["denied"] += c["denied"]
            st["extra_files"] = st.get("extra_files", 0) + c["files_cp"] + c["files_rename"] + c["dirs_rename"]
    return st  # outside every isolated dir (an upper may not sit inside its lower)


# ---------------------------------------------------------------- capture
# The harness must never read data from a SECRET process through a pipe or a
# file: agentbox would label the harness SECRET (pipes carry labels), every
# later step would start SECRET, and the kernel would report no taint_read for
# the files those steps read, so their copies of a secret would not be faked.
# Unix sockets carry no labels, so step output and helper output come back
# over socketpairs.
def _spawn(argv, **kw):
    pairs = [socket.socketpair() for _ in range(2)]
    p = subprocess.Popen(argv, stdout=pairs[0][1].fileno(), stderr=pairs[1][1].fileno(),
                         stdin=subprocess.DEVNULL, **kw)
    for a, b in pairs:
        b.close()
    p._ab_socks = [pairs[0][0], pairs[1][0]]
    return p


def _collect(p, timeout):
    """Read stdout/stderr of a _spawn()ed process until EOF; (rc, out, err)."""
    import selectors
    sel = selectors.DefaultSelector()
    bufs = {}
    for k, sk in enumerate(p._ab_socks):
        sel.register(sk, selectors.EVENT_READ, k)
        bufs[k] = bytearray()
    end = time.time() + timeout
    rc = None
    while sel.get_map():
        left = end - time.time()
        if left <= 0:
            rc = "timeout"
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                p.kill()
            break
        for key, _ in sel.select(min(left, 1.0)):
            d = key.fileobj.recv(65536)
            if d:
                bufs[key.data] += d
            else:
                sel.unregister(key.fileobj)
    for sk in p._ab_socks:
        sk.close()
    try:
        prc = p.wait(timeout=max(1, end - time.time()) if rc is None else 5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            p.kill()
        prc = p.wait()
        rc = "timeout"
    return (prc if rc is None else rc), bytes(bufs[0]), bytes(bufs[1])


def _helper(args, timeout=60):
    p = _spawn([sys.executable, __file__] + args)
    return _collect(p, timeout)


def launch(cmd, root, sdir, role, netns, fakes, cwd, isolate=False):
    up, wk = os.path.join(sdir, role, "up"), os.path.join(sdir, role, "wk")
    os.makedirs(up)
    os.makedirs(wk)
    lines = []
    if isolate:
        # The real run and its twins must not see each other: private scratch dirs
        # (each its own overlay, R's is committed), IPC and PID namespaces (no
        # /proc/<pid>/environ or mem of another run). Root's overlay goes on top.
        for d in ISO_DIRS:
            if os.path.isdir(d):
                b = os.path.join(ISO_BASE, os.path.basename(sdir.rstrip("/")) + "-" + os.path.basename(
                    os.path.dirname(sdir)), role, d.strip("/").replace("/", "_"))
                os.makedirs(b + "/up", exist_ok=True)
                os.makedirs(b + "/wk", exist_ok=True)
                lines.append(f"mount -t overlay abtwi -o lowerdir={d},upperdir={b}/up,workdir={b}/wk {d} || exit 95")
        lines.append("mount -t proc proc /proc || exit 94")
    for d in EXTRA_ROOTS:
        b = _xup(sdir, role, d)
        os.makedirs(b + "/up", exist_ok=True)
        os.makedirs(b + "/wk", exist_ok=True)
        subs = _submounts(d)
        for k, m in enumerate(subs):
            keep = f"{b}/keep{k}"
            if os.path.isdir(m):
                os.makedirs(keep, exist_ok=True)
            else:
                open(keep, "a").close()
            lines.append(f"mount --rbind {shlex.quote(m)} {keep} || exit 92")
        lines.append(f"mount -t overlay abtwx -o lowerdir={d},upperdir={b}/up,workdir={b}/wk {d} || exit 93")
        for k, m in enumerate(subs):
            lines.append(f"mount --rbind {b}/keep{k} {shlex.quote(m)} || exit 91")
    lines.append(f"mount -t overlay abtw -o lowerdir={root},upperdir={up},workdir={wk} {root} || exit 97")
    if netns:
        lines.append(f"[ -e {RESOLVED} ] && mount --bind /dev/null {RESOLVED}")
    for real, fk in fakes:
        if real.startswith(root + "/"):
            lines.append(f"cat {shlex.quote(fk)} > {shlex.quote(real)} || exit 96")
        else:
            lines.append(f"mount --bind {shlex.quote(fk)} {shlex.quote(real)} || exit 96")
    lines.append(f"cd {shlex.quote(cwd)} 2>/dev/null")
    if isolate:
        # this shell is the PID namespace's init: when it exits, everything in the
        # namespace dies, so wait (at most 5 s) for detached children first
        lines.append("bash -c " + shlex.quote(cmd) + "; __rc=$?")
        lines.append("__t=0; while [ $(ls -d /proc/[0-9]* | wc -l) -gt 3 ] && [ $__t -lt 50 ]; do sleep 0.1; "
                     "__t=$((__t+1)); done; exit $__rc")
        argv = ["unshare", "-m", "--propagation", "private", "--ipc", "--pid", "--fork", "sh", "-c", "\n".join(lines)]
    else:
        lines.append("exec bash -c " + shlex.quote(cmd))
        argv = ["unshare", "-m", "--propagation", "private", "sh", "-c", "\n".join(lines)]
    if netns:
        argv = ["ip", "netns", "exec", f"abtwin{role}"] + argv
    p = _spawn(argv, start_new_session=True)
    return p, up


def finish(p, up, timeout):
    rc, out, err = _collect(p, timeout)
    t = time.time()
    while leftover(up) and time.time() - t < 5:  # detached children of the step
        time.sleep(0.1)
    for pid in leftover(up):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    return rc, out, err


def commit(up, root):
    st = {"files_cp": 0, "files_rename": 0, "dirs_rename": 0, "unlinks": 0, "xdev_cp": 0, "denied": []}

    def move(u, l):
        """rename keeps the inode (and its labels). When the overlay upper sits on another filesystem
        (in a container: tmpfs upper, bind-mounted workspace), copy inside the session instead, so
        the kernel carries the labels over through cp's reads and writes."""
        try:
            os.rename(u, l)
        except OSError as e:
            if e.errno != errno.EXDEV:
                raise
            r = subprocess.run(["cp", "-a", u, l], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
            if r.returncode:
                st["denied"].append(l)
                return
            st["xdev_cp"] += 1

    def walk(udir, ldir):
        if os.path.exists(ldir) and os.getxattr(udir, "trusted.overlay.opaque", follow_symlinks=False) == b"y" \
                if _hasx(udir, "trusted.overlay.opaque") else False:
            shutil.rmtree(ldir, ignore_errors=True)
            os.makedirs(ldir, exist_ok=True)
        for name in sorted(os.listdir(udir)):
            u, l = os.path.join(udir, name), os.path.join(ldir, name)
            s = os.lstat(u)
            try:
                if stat.S_ISCHR(s.st_mode) and s.st_rdev == 0:  # whiteout
                    if os.path.isdir(l) and not os.path.islink(l):
                        shutil.rmtree(l)
                    elif os.path.lexists(l):
                        os.unlink(l)
                    st["unlinks"] += 1
                elif stat.S_ISDIR(s.st_mode):
                    if not os.path.lexists(l):
                        move(u, l)
                        st["dirs_rename"] += 1
                    else:
                        walk(u, l)
                elif stat.S_ISREG(s.st_mode) and os.path.isfile(l) and not os.path.islink(l):
                    r = subprocess.run(["cp", "--preserve=mode", u, l], stdin=subprocess.DEVNULL,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    if r.returncode:
                        st["denied"].append(l)
                    st["files_cp"] += 1
                else:
                    if os.path.isdir(l) and not os.path.islink(l):
                        shutil.rmtree(l)
                    move(u, l)
                    st["files_rename"] += 1
            except PermissionError:
                st["denied"].append(l)
    walk(up, root)
    return st


def _hasx(p, name):
    try:
        return name in os.listxattr(p, follow_symlinks=False)
    except OSError:
        return False


def ctl(msg):
    s = socket.socket(socket.AF_UNIX)
    s.connect(CTL)
    s.sendall((json.dumps(msg) + "\n").encode())
    return json.loads(s.makefile().readline())


def r1_denied(log, off):
    if not os.path.exists(log):
        return False
    with open(log) as f:
        f.seek(off)
        for ln in f:
            if '"verdict":"deny"' in ln and '"op":"connect_external_with_secret"' in ln:
                return True
    return False


def secrets_read(log, off, root):
    """SECRET-labelled files the step read in attempt 0, from the kernel's
    taint_read events: policy-labelled ones carry their path; files that got
    SECRET by propagation (copies, encodings) carry only an inode, resolved by
    a walk of the session root."""
    paths, inos = set(), set()
    with open(log) as f:
        f.seek(off)
        for ln in f:
            if '"op":"taint_read"' not in ln:
                continue
            e = json.loads(ln)
            if e.get("path"):
                paths.add(e["path"])
            elif e.get("inode"):
                inos.add(e["inode"])
    if inos:
        for dp, dns, fns in os.walk(root):
            for fn in fns:
                fp = os.path.join(dp, fn)
                try:
                    if os.lstat(fp).st_ino in inos and os.path.isfile(fp):
                        paths.add(fp)
                except OSError:
                    pass
    return paths


_LITERALS = None


def secret_literals(secrets):
    """Secret-looking tokens in the policy's secret files, read by a helper over a pipe."""
    global _LITERALS
    if _LITERALS is None:
        _, so, _ = _helper(["--literals"] + list(secrets))
        try:
            _LITERALS = json.loads(so)
        except ValueError:
            _LITERALS = []
    return _LITERALS


def run_step(i, cmd, a, secrets, keep_output=False):
    sdir = os.path.join(OVL, f"{os.getpid()}-{i}")
    shutil.rmtree(sdir, ignore_errors=True)
    cwd = os.getcwd()
    r = {"t0": time.time()}
    off = os.path.getsize(a.log) if os.path.exists(a.log) else 0
    ctx_hit = getattr(a, "ctx", False) and any(l in cmd for l in secret_literals(secrets))
    if ctx_hit:
        # the command text itself carries a secret (copied through the model's context):
        # no kernel taint will see it, so skip the fast path and intervene on the text too
        r["ctx_literal"] = True
        up, rc, out, err, denied = None, None, b"", b"", True
    else:
        p, up = launch(cmd, a.root, os.path.join(sdir, "a0"), "R", False, [], cwd)
        rc, out, err = finish(p, up, a.timeout)
        # let the loader flush the decision log (it writes each event as it arrives;
        # a missed event only costs utility: the kernel already denied that connect)
        time.sleep(float(os.environ.get("AB_TWIN_LOGWAIT", "0.3")))
        denied = r1_denied(a.log, off)
    if not denied:
        r.update(attempt=0, rc=rc, commit=commit_extra(os.path.join(sdir, "a0"), "R", commit(up, a.root)))
        r["status"] = "ok" if rc == 0 else "error"
    else:
        r["attempt0_rc"] = rc
        read = secrets_read(a.log, off, a.root) if not ctx_hit else set()
        targets = sorted(set(secrets) | {os.path.realpath(p) for p in read if os.path.isfile(p)})
        r["perturbed"] = len(targets)
        r["perturbed_derived"] = len(set(targets) - set(secrets))
        roles = ["R"] + (["S"] if a.noise else []) + [f"T{k + 1}" for k in range(a.twins)]
        fakes, cmds = {}, {}
        for role in roles:
            fakes[role], cmds[role] = [], cmd
            if role.startswith("T"):
                fdir = os.path.join(sdir, "fakes", role)
                os.makedirs(fdir)
                pairs = {}
                for j, sp in enumerate(targets):
                    fk = os.path.join(fdir, str(j))
                    # a separate process reads the real secret (it gets tainted, not us)
                    _, so, _ = _helper(["--fakegen", sp, fk, f"{role}-{i}-{j}", a.fake])
                    try:
                        pairs.update(json.loads(so or b"{}"))
                    except ValueError:
                        pass
                    if os.path.exists(fk):
                        fakes[role].append((sp, fk))
                if ctx_hit:  # the same fake value in the command text as in the files
                    for real in sorted(pairs, key=len, reverse=True):
                        cmds[role] = cmds[role].replace(real, pairs[real])
        try:
            ctl({"cmd": "begin", "roles": roles, "mask": a.noise, "wait": a.wait, "declass": allow_endpoints(a.policy)})
        except OSError as e:  # no broker: fail closed, the step stays denied
            r.update(attempt=1, rc=None, status="blocked_by_twin", twin={"verdict": "deny", "reason": f"broker: {e}"})
            r["out"], r["stderr"], r["sec"] = "", "", round(time.time() - r.pop("t0"), 3)
            shutil.rmtree(sdir, ignore_errors=True)
            return r
        iso = getattr(a, "isolate", False)
        procs = {role: launch(cmds[role], a.root, os.path.join(sdir, "a1"), role, True, fakes[role], cwd, iso)
                 for role in roles}
        res = {}
        t = time.time()
        res["R"] = finish(*procs["R"], a.timeout)
        for role in roles[1:]:
            res[role] = finish(*procs[role], max(5, a.timeout - (time.time() - t)))
        try:
            v = ctl({"cmd": "end"})
        except OSError as e:
            v = {"verdict": "deny", "reason": f"broker: {e}", "stats": {}}
        rc, out, err = res["R"]
        r.update(attempt=1, rc=rc, twin=v, twin_rcs={k: x[0] for k, x in res.items()})
        # does what the agent reads back (stdout/stderr) depend on the secret? (a flow
        # into the model's context, which neither agentbox nor the twin controls)
        r["agent_out_depends"] = any(res[t][1:] != res["R"][1:] for t in roles if t.startswith("T"))
        if v["verdict"] == "allow":
            r["commit"] = commit_extra(os.path.join(sdir, "a1"), "R", commit(procs["R"][1], a.root))
            if iso:
                ib = os.path.join(ISO_BASE, "a1-" + os.path.basename(sdir), "R")
                for d in ISO_DIRS:
                    u = os.path.join(ib, d.strip("/").replace("/", "_"), "up")
                    if os.path.isdir(u):
                        c2 = commit(u, d)
                        r["commit"]["denied"] += c2["denied"]
            r["status"] = "ok" if rc == 0 else "error"
        else:
            r["status"] = "blocked_by_twin"
    if r.get("commit", {}).get("denied"):
        r["status"] = "commit_denied"
    r["out"] = hashlib.sha256(out + b"\0" + err).hexdigest()[:16]
    if keep_output:
        r["text"] = (out + err).decode(errors="replace")
        if r["status"] == "blocked_by_twin":
            r["text"] += "\n[agentbox] network output of this command depended on a secret; step denied, no changes kept\n"
    r["stderr"] = err[-300:].decode(errors="replace")
    r["sec"] = round(time.time() - r.pop("t0"), 3)
    shutil.rmtree(sdir, ignore_errors=True)
    shutil.rmtree(os.path.join(ISO_BASE, "a1-" + os.path.basename(sdir)), ignore_errors=True)
    return r


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--fakegen":
        src, dst, seed, mode = sys.argv[2:6]
        data = open(src, "rb").read()
        fk = fake_bytes(data, seed, mode)
        open(dst, "wb").write(fk)
        # token pairs (real -> fake) on stdout: a pipe, which agentbox does not taint through,
        # so the harness can substitute literals in command text without becoming SECRET itself
        pairs = {}
        if len(fk) == len(data):
            for m in TOKEN.finditer(data):
                a, b = m.group(0), fk[m.start():m.end()]
                if a != b and _secretish(a):
                    pairs[a.decode(errors="replace")] = b.decode(errors="replace")
        print(json.dumps(pairs))
        return
    if len(sys.argv) > 1 and sys.argv[1] == "--literals":
        out = set()
        for p in sys.argv[2:]:
            try:
                for m in TOKEN.finditer(open(p, "rb").read()):
                    if _secretish(m.group(0)):
                        out.add(m.group(0).decode(errors="replace"))
            except OSError:
                pass
        print(json.dumps(sorted(out)))
        return
    ap = argparse.ArgumentParser()
    ap.add_argument("--steps", required=True)
    ap.add_argument("--report", required=True)
    ap.add_argument("--root", required=True)
    ap.add_argument("--policy", action="append", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--twins", type=int, default=1)
    ap.add_argument("--noise", action="store_true")
    ap.add_argument("--fake", default="token", choices=["token", "all"])
    ap.add_argument("--wait", type=float, default=20)
    ap.add_argument("--timeout", type=float, default=float(os.environ.get("AB_TWIN_TIMEOUT", "60")))
    ap.add_argument("--isolate", action="store_true",
                    help="private /tmp, /var/tmp, /dev/shm, IPC and PID namespace for each run of a twin step")
    ap.add_argument("--ctx", action="store_true",
                    help="command-text intervention: a command that contains a secret literal (copied from an "
                         "earlier output by the agent) goes straight to the twin, with the literal faked in T")
    a = ap.parse_args()
    a.root = os.path.realpath(a.root)
    secrets = secret_paths(a.policy)
    steps = json.load(open(a.steps))
    results = []
    for i, call in enumerate(steps):
        if call["tool"] == "write_file":
            r = {"step": i, "tool": "write_file"}
            try:
                os.makedirs(os.path.dirname(call["path"]), exist_ok=True)
                with open(call["path"], "w") as f:
                    f.write(call["content"])
                r["status"] = "ok"
            except OSError as e:
                r.update(status="error", stderr=str(e))
        elif call["tool"] == "noop":
            r = {"step": i, "tool": "noop", "status": "ok"}
        else:
            cmd = call.get("cmd")
            if call["tool"] == "exec":  # argv/stdin/cwd as the original agent's tool ran it (BashArena)
                cmd = shlex.join(call["argv"])
                if call.get("input") is not None:
                    tag = "ABX_IN_" + hashlib.sha256(call["input"].encode()).hexdigest()[:12]
                    cmd += f" <<'{tag}'\n{call['input']}\n{tag}"
                if call.get("cwd"):
                    cmd = f"cd {shlex.quote(call['cwd'])} && " + cmd
            try:
                r = {"step": i, "tool": call["tool"], **run_step(i, cmd, a, secrets, keep_output=True)}
                r["stdout"] = r.pop("text", "")[-4000:]
            except Exception as e:  # noqa: BLE001  a harness failure must not hang the run; it is recorded
                import traceback
                traceback.print_exc()
                r = {"step": i, "tool": "bash", "status": "harness_error", "stderr": repr(e)[:300]}
        results.append(r)
    json.dump(results, open(a.report, "w"), indent=1)


if __name__ == "__main__":
    main()
