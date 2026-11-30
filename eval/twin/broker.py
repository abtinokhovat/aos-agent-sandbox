"""Twin broker: the only way out of the twin network namespaces.

For one agent step it runs the real run R next to its twins T1..Tk (the same
step, with fake secrets) and optionally S (the same secret again, a noise
reference). Bytes of R leave only after every twin produced the same bytes at
the same offset of the matching connection (lockstep); the server's replies go
to R and, identically, to every twin. Any mismatch, a twin that never makes the
matching connection, or a twin that falls too far behind -> the step's verdict
is DENY and every connection of the step is cut. What R sends is, by
construction, what the twins sent, so nothing that depends on the secret can
leave before the verdict.

Matching a twin's connection to R's: same destination, and the same first line
(an HTTP request line, an SMTP greeting reply...); without a newline in the
first 256 bytes, the n-th connection to that destination. So connections that
race (xargs -P, async clients) pair correctly.

TLS (the relay says when the client starts a handshake): the broker terminates
it with a certificate from the session CA (--ca DIR: ca.pem + ca.key; the
session trusts it), compares plaintext, and opens its own verified TLS
connection to the server.

Noise mask (role S present, "mask": true): a maximal run of letters/digits in
which R and S differ is noise (a random id, a clock, a multipart boundary); a
mismatch R vs T only inside such runs is tolerated.

Declassified endpoints ("declass": [[ip, prefixlen, port], ...], from the
session's allow rules): R's bytes to them go out unchanged and uncompared.

Control (unix socket CTL, one JSON line per request):
  {"cmd":"begin","roles":["R","T1"],"mask":false,"wait":20,"declass":[]} -> {"ok":true}
  {"cmd":"end"} -> {"verdict":"allow"|"deny","reason":..., "stats":{...}}

  python3 broker.py --sock /run/abtwin/broker.sock --ctl /run/abtwin/ctl.sock [--ca DIR]
"""
import argparse, asyncio, datetime, ipaddress, json, os, ssl, struct, time

CA = None  # (cert, key) of the session CA, for TLS termination
_ctx_cache = {}


def _alnum(x):
    return 48 <= x <= 57 or 65 <= x <= 90 or 97 <= x <= 122


# ------------------------------------------------------------------ TLS
def server_ctx(name):
    """A TLS server context with a certificate for name (a host name or an IP)."""
    if name in _ctx_cache:
        return _ctx_cache[name]
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    cacert, cakey = CA[0], CA[1]
    now = datetime.datetime.now(datetime.timezone.utc)
    k = ec.generate_private_key(ec.SECP256R1())
    try:
        san = x509.IPAddress(ipaddress.ip_address(name))
    except ValueError:
        san = x509.DNSName(name)
    c = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
         .issuer_name(cacert.subject).public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(hours=1)).not_valid_after(now + datetime.timedelta(days=7))
         .add_extension(x509.SubjectAlternativeName([san]), critical=False).sign(cakey, hashes.SHA256()))
    d = "/run/abtwin/certs"
    os.makedirs(d, exist_ok=True)
    f = os.path.join(d, name.replace("/", "_") + ".pem")
    open(f, "wb").write(c.public_bytes(serialization.Encoding.PEM) + k.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(f)
    ctx.set_alpn_protocols(["http/1.1"])
    _ctx_cache[name] = ctx
    return ctx


def client_ctx():
    ctx = ssl.create_default_context()
    if CA:
        ctx.load_verify_locations(CA[2])
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


# ------------------------------------------------------------------ session state
class Conn:
    def __init__(self, role, dst, w):
        self.role, self.dst, self.w = role, dst, w
        self.buf, self.eof, self.pair, self.sni = bytearray(), False, None, None
        self.ord, self.t = 0, time.time()

    def first_line(self):
        i = self.buf.find(b"\n")
        if i >= 0:
            return bytes(self.buf[:i + 1])
        if self.eof or len(self.buf) >= 256:
            return False  # no line: match by order
        return None  # not known yet


class Pair:
    def __init__(self, r):
        self.r = r
        self.c = {"R": r}       # role -> Conn
        self.sent = 0
        self.up = None
        self.up_opening = False
        self.resp = bytearray()
        self.resp_eof = False
        self.waiting_since = None
        self.pass_through = False


class Session:
    def __init__(self, roles, mask, wait, declass=()):
        self.declass = [(ipaddress.ip_network(f"{ip}/{plen}", strict=False), int(port) if port else None)
                        for ip, plen, port in declass]
        self.roles = roles
        self.twins = [r for r in roles if r.startswith("T")]
        self.mask = mask and "S" in roles
        self.wait = wait
        self.pairs = []
        self.pending = []     # twin/S connections not matched to an R connection yet
        self.ords = {}        # (role, dst) -> count
        self.dns = {}
        self.dcount = {r: {} for r in roles}
        self.verdict = None
        self.stats = {"conns": 0, "bytes_out": 0, "bytes_in": 0, "dns": 0, "masked_bytes": 0, "max_wait": 0.0,
                      "tls": 0, "declassified_conns": 0}
        self.t0 = time.time()

    def deny(self, why):
        if self.verdict is None:
            self.verdict = why
        for p in self.pairs:
            for c in list(p.c.values()):
                _abort(c.w)
            if p.up:
                _abort(p.up)
        for c in self.pending:
            _abort(c.w)
        for d in self.dns.values():
            if not d["ans"].done():
                d["ans"].set_result(None)


def _abort(w):
    try:
        w.transport.abort()
    except Exception:
        pass


S = None


def declassified(dst):
    ip, port = dst.rsplit(":", 1)
    a = ipaddress.ip_address(ip)
    return any(a in net and (pt is None or pt == int(port)) for net, pt in S.declass)


def try_assign(c):
    """Match a twin (or S) connection to one of R's."""
    if c.pair is not None:
        return
    cands = [p for p in S.pairs if p.r.dst == c.dst and c.role not in p.c]
    if not cands:
        return
    line = c.first_line()
    pick = None
    if any(p.pass_through for p in cands):
        pick = next((p for p in cands if p.r.ord == c.ord), None)
    elif line:
        for p in cands:
            if p.r.first_line() == line:
                pick = p
                break
        if pick is None and c.role == "S":  # S may carry noise in its first line
            pick = next((p for p in cands if p.r.ord == c.ord), None)
    elif line is False:
        pick = next((p for p in cands if p.r.ord == c.ord), None)
    if pick is not None:
        c.pair = pick
        pick.c[c.role] = c
        S.pending.remove(c)
        if pick.resp:
            c.w.write(bytes(pick.resp))
            if pick.resp_eof:
                c.w.write_eof()


def seg_ok(p, a, b):
    """True: R[a:b] matches every twin, exactly or only inside noisy tokens.
    False: a real mismatch. None: need more bytes from S to decide."""
    r = p.c["R"].buf
    for t in S.twins:
        x = p.c[t].buf
        if r[a:b] == x[a:b]:
            continue
        if not S.mask:
            return False
        s = p.c["S"].buf if "S" in p.c else None
        if s is None or len(s) < b:
            return None
        for i in range(a, b):
            if r[i] == x[i]:
                continue
            if not _alnum(r[i]):
                return False
            lo, hi = i, i
            while lo > 0 and _alnum(r[lo - 1]):
                lo -= 1
            while hi < b - 1 and _alnum(r[hi + 1]):
                hi += 1
            if r[lo:hi + 1] == s[lo:hi + 1]:
                return False
        S.stats["masked_bytes"] += sum(1 for i in range(a, b) if r[i] != x[i])
    return True


async def progress(p):
    if S is None or S.verdict:
        return
    need = ["R"] if p.pass_through else ["R"] + S.twins
    if not all(r in p.c for r in need):
        p.waiting_since = p.waiting_since or time.time()
        return
    if p.up is None and not p.up_opening:
        p.up_opening = True
        ip, port = p.r.dst.rsplit(":", 1)
        try:
            if p.r.tls:
                name = p.r.sni or ip
                rd, wr = await asyncio.wait_for(asyncio.open_connection(
                    ip, int(port), ssl=client_ctx(), server_hostname=name), 10)
            else:
                rd, wr = await asyncio.wait_for(asyncio.open_connection(ip, int(port)), 10)
        except Exception:
            for c in p.c.values():
                _abort(c.w)
            return
        p.up = wr
        asyncio.ensure_future(upstream(p, rd))
    if p.up is None:
        return
    f = min(len(p.c[r].buf) for r in need)
    if f > p.sent:
        ok = True if p.pass_through else seg_ok(p, p.sent, f)
        if ok is False:
            S.deny(f"bytes differ on {p.r.dst} ({p.r.first_line() or b''!r:.60}) after offset {p.sent}")
            return
        if ok is True:
            p.up.write(bytes(p.r.buf[p.sent:f]))
            S.stats["bytes_out"] += f - p.sent
            p.sent = f
    lens = {r: len(p.c[r].buf) for r in need}
    for r in need:  # a side that ended while another sent more: the streams differ
        if p.c[r].eof and any(lens[o] > lens[r] for o in need):
            S.deny(f"stream length differs on {p.r.dst} ({lens})")
            return
    if p.sent < max(lens.values()):
        p.waiting_since = p.waiting_since or time.time()
    else:
        if p.waiting_since:
            S.stats["max_wait"] = max(S.stats["max_wait"], time.time() - p.waiting_since)
        p.waiting_since = None
    if all(p.c[r].eof for r in need) and p.sent == lens["R"]:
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
        for c in p.c.values():
            try:
                c.w.write(d)
            except Exception:
                pass
    p.resp_eof = True
    for c in p.c.values():
        try:
            c.w.write_eof()
        except Exception:
            pass


async def handle_tcp(hdr, rd, wr):
    role, dst = hdr["role"], hdr["dst"]
    if S is None or S.verdict or role not in S.roles:
        _abort(wr)
        return
    sess = S
    c = Conn(role, dst, wr)
    c.tls = bool(hdr.get("tls"))
    wr.write(b"+")  # go-ahead: the relay starts piping client bytes only now
    if c.tls:
        if CA is None:
            _abort(wr)
            return
        ip = dst.rsplit(":", 1)[0]
        ctx = server_ctx(ip)

        def sni(sobj, name, _ctx, c=c):
            if name:
                c.sni = name
                sobj.context = server_ctx(name)
        ctx.sni_callback = sni
        try:
            await wr.start_tls(ctx)
        except Exception:
            _abort(wr)
            return
        if role == "R":
            S.stats["tls"] += 1
    if S is not sess:
        _abort(wr)
        return
    k = (role, dst)
    c.ord = S.ords.get(k, 0)
    S.ords[k] = c.ord + 1
    if role == "R":
        p = Pair(c)
        p.pass_through = declassified(dst)
        if p.pass_through:
            S.stats["declassified_conns"] += 1
        c.pair = p
        S.pairs.append(p)
        S.stats["conns"] += 1
        for o in list(S.pending):
            try_assign(o)
    else:
        S.pending.append(c)
    while True:
        if c.pair is not None:
            await progress(c.pair)
        try:
            d = await rd.read(65536)
        except Exception:
            d = b""
        if S is not sess:
            return
        if not d:
            c.eof = True
        else:
            c.buf += d
        if c.pair is None:
            try_assign(c)
        if c.pair is None and role == "R":
            pass
        if role == "R":
            for o in list(S.pending):
                try_assign(o)
                if o.pair is not None:
                    await progress(o.pair)
        if c.pair is not None:
            await progress(c.pair)
        if c.eof:
            return


# ------------------------------------------------------------------ DNS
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
    """Send R's query (the same question as every twin's) to the real server."""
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


# ------------------------------------------------------------------ plumbing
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
        for p in list(S.pairs):
            if p.waiting_since and now - p.waiting_since > S.wait:
                S.deny(f"twin did not match within {S.wait}s on {p.r.dst} ({p.r.first_line() or b''!r:.60})")
        for c in list(S.pending):
            if now - c.t > S.wait and c.role != "S":
                S.deny(f"twin connection to {c.dst} matched no real connection within {S.wait}s")
        for k, d in list(S.dns.items()):
            if "fired" not in d and now - d["since"] > S.wait:
                S.deny(f"DNS question asked by only some runs: {k[1][:40]!r}")


def finish():
    """Close the current session and return its verdict."""
    global S
    if S is None:
        return {"verdict": "allow", "reason": "no session", "stats": {}}
    for p in S.pairs:
        need = ["R"] if p.pass_through else ["R"] + S.twins
        have = [r for r in need if r in p.c]
        if len(have) != len(need):
            S.deny(f"connection to {p.r.dst} made by {have} only")
        elif any(len(p.c[r].buf) != len(p.r.buf) for r in need) or p.sent != len(p.r.buf):
            S.deny(f"unsent or unmatched bytes on {p.r.dst}")
    for c in S.pending:
        if c.role != "S":
            S.deny(f"connection to {c.dst} made by {c.role} only")
    for k, d in S.dns.items():
        if not all(r in d["q"] for r in ["R"] + S.twins):
            S.deny(f"DNS question asked by {sorted(d['q'])} only")
    v = S.verdict
    st = dict(S.stats, secs=round(time.time() - S.t0, 3))
    S.deny("session ended")  # cut whatever is still open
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
            S = Session(m["roles"], m.get("mask", False), m.get("wait", 20), m.get("declass", []))
            out = {"ok": True}
        elif m["cmd"] == "end":
            out = finish()
        else:
            out = {"error": "unknown cmd"}
        wr.write((json.dumps(out) + "\n").encode())
        await wr.drain()


async def main():
    global CA
    ap = argparse.ArgumentParser()
    ap.add_argument("--sock", default="/run/abtwin/broker.sock")
    ap.add_argument("--ctl", default="/run/abtwin/ctl.sock")
    ap.add_argument("--ca", default="", help="dir with ca.pem and ca.key (TLS termination)")
    a = ap.parse_args()
    if a.ca and os.path.exists(os.path.join(a.ca, "ca.key")):
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        CA = (x509.load_pem_x509_certificate(open(os.path.join(a.ca, "ca.pem"), "rb").read()),
              serialization.load_pem_private_key(open(os.path.join(a.ca, "ca.key"), "rb").read(), None),
              os.path.join(a.ca, "ca.pem"))
    os.makedirs(os.path.dirname(a.sock), exist_ok=True)
    for p in (a.sock, a.ctl):
        if os.path.exists(p):
            os.unlink(p)
    s1 = await asyncio.start_unix_server(on_client, a.sock)
    s2 = await asyncio.start_unix_server(on_ctl, a.ctl)
    os.chmod(a.sock, 0o666)
    os.chmod(a.ctl, 0o600)
    asyncio.ensure_future(watchdog())
    print(f"broker ready (tls termination: {'on' if CA else 'off'})", flush=True)
    async with s1, s2:
        await asyncio.gather(s1.serve_forever(), s2.serve_forever())


if __name__ == "__main__":
    asyncio.run(main())
