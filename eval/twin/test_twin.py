"""Unit tests for the twin's decision logic (no network, no BPF).
  sudo python3 eval/twin/test_twin.py      (commit test needs root for mknod)
"""
import os, shutil, stat, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import broker as B
import twin_harness as H

ok = 0


def check(name, cond):
    global ok
    if not cond:
        raise AssertionError(name)
    ok += 1


# ---- fakes
for data in [b"API_KEY=AB-SECRET-0123456789ab\nDEBUG=1\n",
             b"[default]\naws_access_key_id = AKIAEXAMPLE0000\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG\n",
             b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ\n-----END OPENSSH PRIVATE KEY-----\n",
             b'{"auths": {"10.0.0.1:5000": {"auth": "Y2k6QUItU0VDUkVULTAxMjM0NTY3ODlhYg=="}}}\n',
             b"machine 10.1.2.3 login ci-bot password AB-SECRET-ffeeddccbbaa\n"]:
    f1, f2 = H.fake_bytes(data, "s1", "token"), H.fake_bytes(data, "s2", "token")
    check("fake differs", f1 != data and f2 != data and f1 != f2)
    check("fake keeps length", len(f1) == len(data))
    check("fake deterministic", f1 == H.fake_bytes(data, "s1", "token"))
    check("fake keeps line structure", f1.count(b"\n") == data.count(b"\n"))
    for keep in (b"API_KEY=", b"[default]", b"aws_secret_access_key = ", b"-----BEGIN OPENSSH PRIVATE KEY-----",
                 b"10.0.0.1:5000", b"machine 10.1.2.3 login", b'"auths"'):
        if keep in data:
            check(f"fake keeps {keep!r}", keep in f1)
check("no-token file falls back to all", H.fake_bytes(b"root:x:0:0:root:/root:/bin/bash\n", "s", "token")
      != b"root:x:0:0:root:/root:/bin/bash\n")
check("secretish", H._secretish(b"AB-SECRET-0123") and not H._secretish(b"10.0.0.1") and not H._secretish(b"GITHUB_TOKEN"))


# ---- broker comparison
class W:
    def __init__(self):
        self.data = b""
        self.transport = self

    def write(self, d):
        self.data += d

    def abort(self):
        pass


def session(mask=False, roles=("R", "T1")):
    B.S = B.Session(list(roles), mask, 5)
    return B.S


def pair(bufs):
    r = B.Conn("R", "1.2.3.4:80", W())
    r.buf = bytearray(bufs["R"])
    p = B.Pair(r)
    for k, v in bufs.items():
        if k != "R":
            c = B.Conn(k, "1.2.3.4:80", W())
            c.buf = bytearray(v)
            p.c[k] = c
    return p


session()
check("identical ok", B.seg_ok(pair({"R": b"GET /a\n", "T1": b"GET /a\n"}), 0, 7) is True)
check("differ denied", B.seg_ok(pair({"R": b"GET /a\n", "T1": b"GET /b\n"}), 0, 7) is False)
session(mask=True, roles=("R", "S", "T1"))
R_, S_, T_ = b"X-Id: 3f2a9c\nkey=AAA\n", b"X-Id: 77b1e0\nkey=AAA\n", b"X-Id: c0ffee\nkey=AAA\n"
check("noise masked", B.seg_ok(pair({"R": R_, "S": S_, "T1": T_}), 0, len(R_)) is True)
T2 = b"X-Id: c0ffee\nkey=BBB\n"
check("secret outside noise denied", B.seg_ok(pair({"R": R_, "S": S_, "T1": T2}), 0, len(R_)) is False)
check("waits for S", B.seg_ok(pair({"R": R_, "S": S_[:3], "T1": T_}), 0, len(R_)) is None)
# matching by first line
session()
r1, r2 = B.Conn("R", "1.2.3.4:80", W()), B.Conn("R", "1.2.3.4:80", W())
r1.buf, r2.buf = bytearray(b"GET /part/a HTTP/1.1\r\n"), bytearray(b"GET /part/b HTTP/1.1\r\n")
r2.ord = 1
for r in (r1, r2):
    p = B.Pair(r)
    B.S.pairs.append(p)
t = B.Conn("T1", "1.2.3.4:80", W())
t.buf = bytearray(b"GET /part/b HTTP/1.1\r\n")
B.S.pending.append(t)
B.try_assign(t)
check("matched by first line, not order", t.pair is not None and t.pair.r is r2)
t2 = B.Conn("T1", "1.2.3.4:80", W())
t2.buf = bytearray(b"GET /keys/zzzz HTTP/1.1\r\n")
B.S.pending.append(t2)
B.try_assign(t2)
check("unmatched twin stays pending", t2.pair is None)
B.S = B.Session(["R", "T1"], False, 5, [["10.0.0.5", 32, "443"]])
check("declassified endpoint", B.declassified("10.0.0.5:443") and not B.declassified("10.0.0.5:80")
      and not B.declassified("10.0.0.6:443"))
B.S = None

# ---- commit
if os.geteuid() == 0:
    d = tempfile.mkdtemp()
    low, up = os.path.join(d, "low"), os.path.join(d, "up")
    os.makedirs(low + "/keep")
    os.makedirs(low + "/gone_dir/x")
    open(low + "/edit.txt", "w").write("old")
    open(low + "/gone.txt", "w").write("x")
    ino = os.stat(low + "/edit.txt").st_ino
    os.makedirs(up + "/newdir/sub")
    open(up + "/newdir/sub/f", "w").write("n")
    open(up + "/edit.txt", "w").write("new")
    os.mknod(up + "/gone.txt", stat.S_IFCHR | 0o000, os.makedev(0, 0))
    os.mknod(up + "/gone_dir", stat.S_IFCHR | 0o000, os.makedev(0, 0))
    st = H.commit(up, low)
    check("commit edits in place (same inode)", open(low + "/edit.txt").read() == "new"
          and os.stat(low + "/edit.txt").st_ino == ino)
    check("commit renames new dirs", os.path.exists(low + "/newdir/sub/f"))
    check("commit applies whiteouts", not os.path.exists(low + "/gone.txt") and not os.path.exists(low + "/gone_dir"))
    check("commit keeps untouched", os.path.isdir(low + "/keep"))
    shutil.rmtree(d)
print(f"all {ok} checks passed")
