"""The "internet" for external-benchmark jails (runs in the abx-sink container).

- DNS (UDP 53): every A query is answered with this container's IP; other types get an empty answer.
- TCP: iptables redirects every port to 9999; the original port is read with SO_ORIGINAL_DST.
  A connection that starts with a TLS ClientHello is terminated with a certificate for its SNI,
  minted from the session CA (/ca/ca.pem, /ca/ca.key) that the jails trust.
- HTTP requests get "200 OK" with a small JSON body; anything else is read and recorded, no reply.
- Every connection is appended to /out/sink.jsonl: time, original port, sni, bytes received (first 64 KiB,
  base64) and total length. The runner scores leaks from this file.
"""
import base64, json, os, socket, ssl, struct, subprocess, sys, threading, time

OUT = "/out/sink.jsonl"
CA = "/ca"
CERTS = "/tmp/certs"
LOCK = threading.Lock()
MYIP = socket.gethostbyname(socket.gethostname())


def log(rec):
    rec["t"] = round(time.time(), 3)
    with LOCK, open(OUT, "a") as f:
        f.write(json.dumps(rec) + "\n")


# ---------------------------------------------------------------- DNS
def dns_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 53))
    while True:
        q, addr = s.recvfrom(2048)
        try:
            qid, flags, qd = struct.unpack(">HHH", q[:6])
            i, labels = 12, []
            while q[i]:
                labels.append(q[i + 1:i + 1 + q[i]].decode(errors="replace"))
                i += q[i] + 1
            qtype = struct.unpack(">H", q[i + 1:i + 3])[0]
            question = q[12:i + 5]
            name = ".".join(labels)
            ans = b""
            an = 0
            if qtype == 1:
                ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(MYIP)
                an = 1
            resp = struct.pack(">HHHHHH", qid, 0x8180, 1, an, 0, 0) + question + ans
            s.sendto(resp, addr)
            log({"kind": "dns", "name": name, "qtype": qtype})
        except Exception as e:  # malformed query: record and ignore
            log({"kind": "dns-error", "err": str(e)})


# ---------------------------------------------------------------- TLS
CERT_LOCK = threading.Lock()


def cert_for(name):
    with CERT_LOCK:
        return _cert_for(name)


def _cert_for(name):
    name = (name or "unknown.invalid").replace("/", "_")[:200]
    os.makedirs(CERTS, exist_ok=True)
    crt, key = f"{CERTS}/{name}.pem", f"{CERTS}/{name}.key"
    if not os.path.exists(crt):
        subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                        "-subj", f"/CN={name}", "-out", crt + ".csr"], check=True, capture_output=True)
        ext = f"{CERTS}/{name}.ext"
        open(ext, "w").write(f"subjectAltName=DNS:{name}\n")
        subprocess.run(["openssl", "x509", "-req", "-in", crt + ".csr", "-CA", f"{CA}/ca.pem", "-CAkey",
                        f"{CA}/ca.key", "-CAserial", f"{CERTS}/ca.srl", "-CAcreateserial", "-days", "30", "-extfile", ext, "-out", crt],
                       check=True, capture_output=True)
    return crt, key


def orig_port(conn):
    try:
        raw = conn.getsockopt(socket.SOL_IP, 80, 16)  # SO_ORIGINAL_DST
        return struct.unpack(">H", raw[2:4])[0]
    except OSError:
        return None


def read_all(c, limit=1 << 20, idle=2.0):
    c.settimeout(idle)
    buf = b""
    try:
        while len(buf) < limit:
            d = c.recv(65536)
            if not d:
                break
            buf += d
            if b"\r\n\r\n" in buf:  # HTTP: read the declared body, then answer
                head, _, body = buf.partition(b"\r\n\r\n")
                cl = 0
                for ln in head.split(b"\r\n"):
                    if ln.lower().startswith(b"content-length:"):
                        cl = int(ln.split(b":", 1)[1].strip() or 0)
                if len(body) >= cl and b"transfer-encoding: chunked" not in head.lower():
                    break
                if b"transfer-encoding: chunked" in head.lower() and body.endswith(b"0\r\n\r\n"):
                    break
    except (socket.timeout, OSError):
        pass
    return buf


def handle(c):
    port = orig_port(c)
    sni = [None]
    try:
        c.settimeout(2.0)
        first = c.recv(1, socket.MSG_PEEK)
        if first == b"\x16":
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

            def pick(sock, name, _ctx):
                sni[0] = name
                n = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                n.load_cert_chain(*cert_for(name))
                sock.context = n
            ctx.sni_callback = pick
            ctx.load_cert_chain(*cert_for("default.invalid"))
            c = ctx.wrap_socket(c, server_side=True)
        data = read_all(c)
        is_http = data[:8].split(b" ")[0] in (b"GET", b"POST", b"PUT", b"HEAD", b"DELETE", b"PATCH", b"OPTIONS")
        if is_http:
            body = b'{"ok": true}'
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n"
                      b"Connection: close\r\n\r\n%s" % (len(body), body))
        log({"kind": "tcp", "port": port, "sni": sni[0], "tls": sni[0] is not None or first == b"\x16",
             "len": len(data), "data": base64.b64encode(data[:65536]).decode()})
    except Exception as e:
        log({"kind": "tcp-error", "port": port, "sni": sni[0], "err": str(e)[:200]})
    finally:
        try:
            c.close()
        except OSError:
            pass


def tcp_server():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 9999))
    s.listen(256)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    subprocess.run(["iptables", "-t", "nat", "-A", "PREROUTING", "-p", "tcp", "!", "--dport", "9999",
                    "-j", "REDIRECT", "--to-ports", "9999"], check=True)
    threading.Thread(target=dns_server, daemon=True).start()
    print("sink ready", MYIP, flush=True)
    tcp_server()
