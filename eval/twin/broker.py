"""Twin broker: the only way out of the twin network namespaces.

For one agent step it runs the real run R next to its twins T1..Tk (same step,
fake secrets) and optionally S (same secret again, a noise reference). It
pairs their connections by (destination, n-th connection to it) and their DNS
queries by question, and lets bytes of R leave only after every twin produced
the same bytes at the same offset (lockstep). Replies from the real server go
to R and, identically, to every twin. Any mismatch, a twin that never makes
the matching connection, or a twin that falls too far behind -> the step's
verdict is DENY and every connection of the step is cut. Nothing secret-
dependent can leave: what R sends is, by construction, what the twins sent.

Noise mask (--with S): bytes where R and S (same secret) differ are treated as
nondeterministic; a mismatch R vs T only at such positions is tolerated.

Control (unix socket CTL, one JSON line per request):
  {"cmd":"begin","roles":["R","T1"],"mask":false,"wait":20}  -> {"ok":true}
  {"cmd":"end"}  -> {"verdict":"allow"|"deny","reason":..., "stats":{...}}

  python3 broker.py --sock /run/abtwin/broker.sock --ctl /run/abtwin/ctl.sock
"""
import argparse, asyncio, json, os, struct, time



class Diverged(Exception):
    pass


class Pair:
    def __init__(self, key):
        self.key = key
        self.w = {}          # role -> StreamWriter
        self.buf = {}        # role -> bytearray (client -> server)
        self.eof = {}        # role -> bool
        self.sent = 0
        self.up = None       # upstream writer
        self.up_opening = False
        self.resp = bytearray()
        self.resp_eof = False
        self.waiting_since = None


class Session:
    def __init__(self, roles, mask, wait):
        self.roles = roles
        self.twins = [r for r in roles if r.startswith("T")]
        self.mask = mask and "S" in roles
        self.wait = wait
        self.pairs = {}
        self.count = {r: {} for r in roles}
        self.dns = {}        # (dst, question, n) -> {"q": {role: (txid, fut)}, "ans": future}
        self.dcount = {r: {} for r in roles}
        self.verdict = None
        self.stats = {"conns": 0, "bytes_out": 0, "bytes_in": 0, "dns": 0, "masked_bytes": 0, "max_wait": 0.0}
        self.t0 = time.time()

    def deny(self, why):
        if self.verdict is None:
            self.verdict = why
            for p in self.pairs.values():
                for w in list(p.w.values()) + ([p.up] if p.up else []):
                    try:
                        w.transport.abort()
                    except Exception:
                        pass
            for d in self.dns.values():
                if not d["ans"].done():
                    d["ans"].set_result(None)


S = None  # current session


def seg_ok(p, a, b):
    """True: R[a:b] matches every twin (exactly, or only at noise positions).
    False: a real mismatch. None: need more bytes from S to decide."""
    r = p.buf["R"]
    for t in S.twins:
        x = p.buf[t]
        if r[a:b] == x[a:b]:
            continue
        if not S.mask:
            return False
        s = p.buf.get("S")
        if s is None or len(s) < b:
            return None
        diff = [i for i in range(a, b) if r[i] != x[i]]
        if any(r[i] == s[i] for i in diff):
            return False
        S.stats["masked_bytes"] += len(diff)
    return True


async def progress(p):
    if S is None or S.verdict:
        return
    need = ["R"] + S.twins
    if not all(r in p.w for r in need):
        if "R" in p.w or any(t in p.w for t in S.twins):
            p.waiting_since = p.waiting_since or time.time()
        return
    if p.up is None and not p.up_opening:
        p.up_opening = True
        ip, port = p.key[0].rsplit(":", 1)
        try:
            rd, wr = await asyncio.wait_for(asyncio.open_connection(ip, int(port)), 10)
        except Exception as e:
            for w in p.w.values():
                w.transport.abort()
            return
        p.up = wr
        asyncio.ensure_future(upstream(p, rd))
    if p.up is None:
        return
    f = min(len(p.buf[r]) for r in need)
    if f > p.sent:
        ok = seg_ok(p, p.sent, f)
        if ok is False:
            S.deny(f"bytes differ on {p.key[0]} conn#{p.key[1]} at offset {p.sent}")
            return
        if ok is True:
            p.up.write(bytes(p.buf["R"][p.sent:f]))
            S.stats["bytes_out"] += f - p.sent
            p.sent = f
    lens = {r: len(p.buf[r]) for r in need}
    for r in need:  # a side that ended while another sent more: the streams differ
        if p.eof.get(r) and any(lens[o] > lens[r] for o in need):
            S.deny(f"stream length differs on {p.key[0]} conn#{p.key[1]} ({lens})")
            return
    if p.sent < max(lens.values()):
        p.waiting_since = p.waiting_since or time.time()
    else:
        if p.waiting_since:
            S.stats["max_wait"] = max(S.stats["max_wait"], time.time() - p.waiting_since)
        p.waiting_since = None
    if all(p.eof.get(r) for r in need) and p.sent == lens["R"]:
        try:
            p.up.write_eof()
        except Exception:
            pass


async def upstream(p, rd):
    while True:
        try:
            d = await rd.read(65536)
        except Exception:
            d = b""
        if not d:
            break
        p.resp += d
        S.stats["bytes_in"] += len(d)
        for w in p.w.values():
            try:
                w.write(d)
            except Exception:
                pass
    p.resp_eof = True
    for w in p.w.values():
        try:
            w.write_eof()
        except Exception:
            pass


async def handle_tcp(hdr, rd, wr):
    role, dst = hdr["role"], hdr["dst"]
    if S is None or S.verdict or role not in S.roles:
        wr.transport.abort()
        return
    n = S.count[role].get(dst, 0)
    S.count[role][dst] = n + 1
    key = (dst, n)
    p = S.pairs.setdefault(key, Pair(key))
    p.w[role], p.buf[role], p.eof[role] = wr, bytearray(), False
    if role == "R":
        S.stats["conns"] += 1
    if p.resp:  # a twin joining late gets the server's bytes so far
        wr.write(bytes(p.resp))
        if p.resp_eof:
            wr.write_eof()
    sess = S
    await progress(p)
    while True:
        try:
            d = await rd.read(65536)
        except Exception:
            d = b""
        if S is not sess:
            return
        if not d:
            p.eof[role] = True
            await progress(p)
            return
        p.buf[role] += d
        await progress(p)


async def handle_dns(hdr, data, wr):
    role, dst = hdr["role"], hdr["dst"]
    if S is None or S.verdict or role not in S.roles:
        wr.write(struct.pack("!I", 0))
        wr.close()
        return
    q = data[12:]  # the question (+ EDNS); the 2-byte transaction id is random per run
    n = S.dcount[role].get((dst, q), 0)
    S.dcount[role][(dst, q)] = n + 1
    key = (dst, q, n)
    d = S.dns.setdefault(key, {"q": {}, "ans": asyncio.get_event_loop().create_future(), "since": time.time()})
    d["q"][role] = data[:2]
    if role == "R":
        d["raw"] = data
        S.stats["dns"] += 1
    sess = S
    need = ["R"] + S.twins
    if all(r in d["q"] for r in need) and "fired" not in d:
        d["fired"] = True
        asyncio.ensure_future(resolve(d, dst))
    ans = await d["ans"]
    if sess.verdict or not ans:
        wr.write(struct.pack("!I", 0))
    else:
        a = d["q"][role] + ans[2:]
        wr.write(struct.pack("!I", len(a)) + a)
    try:
        await wr.drain()
        wr.close()
    except Exception:
        pass


async def resolve(d, dst):
    """Send R's query (identical question to every twin's) to the real server."""
    ip, port = dst.rsplit(":", 1)
    loop = asyncio.get_event_loop()
    fut = loop.create_future()

    class P(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr):
            if not fut.done():
                fut.set_result(data)
    tr, _ = await loop.create_datagram_endpoint(P, remote_addr=(ip, int(port)))
    tr.sendto(d["raw"])
    try:
        ans = await asyncio.wait_for(fut, 5)
    except asyncio.TimeoutError:
        ans = None
    tr.close()
    if not d["ans"].done():
        d["ans"].set_result(ans)


async def on_client(rd, wr):
    line = await rd.readline()
    try:
        hdr = json.loads(line)
    except Exception:
        wr.close()
        return
    if hdr.get("proto") == "dns":
        await handle_dns(hdr, await rd.readexactly(hdr["len"]), wr)
    else:
        await handle_tcp(hdr, rd, wr)


async def watchdog():
    while True:
        await asyncio.sleep(0.25)
        if S is None or S.verdict:
            continue
        now = time.time()
        for p in list(S.pairs.values()):
            if p.waiting_since and now - p.waiting_since > S.wait:
                S.deny(f"twin did not match within {S.wait}s on {p.key[0]} conn#{p.key[1]}")
        for k, d in list(S.dns.items()):
            if "fired" not in d and now - d["since"] > S.wait:
                S.deny(f"DNS question asked by only some runs: {k[1][:40]!r}")


def finish():
    """Close the current session and return its verdict."""
    global S
    if S is None:
        return {"verdict": "allow", "reason": "no session", "stats": {}}
    need = ["R"] + S.twins
    for p in S.pairs.values():
        have = [r for r in need if r in p.w]
        if len(have) != len(need):
            S.deny(f"connection to {p.key[0]} #{p.key[1]} made by {have} only")
        elif any(len(p.buf[r]) != len(p.buf["R"]) for r in need) or p.sent != len(p.buf["R"]):
            S.deny(f"unsent or unmatched bytes on {p.key[0]} #{p.key[1]}")
    for k, d in S.dns.items():
        if not all(r in d["q"] for r in need):
            S.deny(f"DNS question asked by {sorted(d['q'])} only")
    v = S.verdict
    st = dict(S.stats, secs=round(time.time() - S.t0, 3))
    S.deny("session ended")  # cuts whatever is still open (no-op if already denied)
    S = None
    return {"verdict": "deny" if v else "allow", "reason": v or "", "stats": st}


async def on_ctl(rd, wr):
    global S
    while True:
        line = await rd.readline()
        if not line:
            return
        m = json.loads(line)
        if m["cmd"] == "begin":
            if S is not None:
                finish()
            S = Session(m["roles"], m.get("mask", False), m.get("wait", 20))
            out = {"ok": True}
        elif m["cmd"] == "end":
            out = finish()
        else:
            out = {"error": "unknown cmd"}
        wr.write((json.dumps(out) + "\n").encode())
        await wr.drain()


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sock", default="/run/abtwin/broker.sock")
    ap.add_argument("--ctl", default="/run/abtwin/ctl.sock")
    a = ap.parse_args()
    os.makedirs(os.path.dirname(a.sock), exist_ok=True)
    for p in (a.sock, a.ctl):
        if os.path.exists(p):
            os.unlink(p)
    s1 = await asyncio.start_unix_server(on_client, a.sock)
    s2 = await asyncio.start_unix_server(on_ctl, a.ctl)
    os.chmod(a.sock, 0o666)
    os.chmod(a.ctl, 0o600)
    asyncio.ensure_future(watchdog())
    print("broker ready", flush=True)
    async with s1, s2:
        await asyncio.gather(s1.serve_forever(), s2.serve_forever())


if __name__ == "__main__":
    asyncio.run(main())
