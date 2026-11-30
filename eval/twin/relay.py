"""Relay inside one twin network namespace (role R, S, T1 or T2).

Every TCP connection to a non-loopback IPv4 address is steered here by the
sk_lookup program (enforcer/twinnet); DNS (UDP 53 to any address, including the
127.0.0.53 stub) arrives on a socket bound to 0.0.0.0:53 thanks to the
namespace's "local 0.0.0.0/0 dev lo" route. Both are handed to the broker on
the host over a unix socket, tagged with this namespace's role and the
original destination. The relay itself decides nothing.

  ip netns exec abtwinR python3 relay.py --role R --broker /run/abtwin/broker.sock --twinnet DIR
"""
import argparse, json, os, socket, struct, subprocess, sys, threading

IP_PKTINFO = 8


def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    for s, how in ((b, socket.SHUT_WR), (a, socket.SHUT_RD)):
        try:
            s.shutdown(how)
        except OSError:
            pass


def tcp_conn(c, role, broker):
    ip, port = c.getsockname()
    # does the client start a TLS handshake? (peek, nothing consumed; wait at most 2 s:
    # server-speaks-first protocols send nothing)
    tls = False
    try:
        c.settimeout(2)
        tls = c.recv(1, socket.MSG_PEEK) == b"\x16"
    except OSError:
        pass
    c.settimeout(None)
    try:
        u = socket.socket(socket.AF_UNIX)
        u.connect(broker)
        u.sendall((json.dumps({"role": role, "proto": "tcp", "dst": f"{ip}:{port}", "tls": tls}) + "\n").encode())
        # wait for the broker's go-ahead, so no client byte is read with the header
        # (TLS termination needs the ClientHello to reach the TLS layer intact)
        if u.recv(1) != b"+":
            raise OSError("broker refused")
    except OSError:
        c.close()
        return
    t = threading.Thread(target=pipe, args=(u, c), daemon=True)
    t.start()
    pipe(c, u)
    t.join()
    c.close()
    u.close()


def dns_query(sock, data, src, dst, role, broker):
    try:
        u = socket.socket(socket.AF_UNIX)
        u.settimeout(60)
        u.connect(broker)
        u.sendall((json.dumps({"role": role, "proto": "dns", "dst": f"{dst}:53", "len": len(data)}) + "\n").encode() + data)
        hdr = b""
        while len(hdr) < 4:
            x = u.recv(4 - len(hdr))
            if not x:
                return
            hdr += x
        n = struct.unpack("!I", hdr)[0]
        ans = b""
        while len(ans) < n:
            x = u.recv(n - len(ans))
            if not x:
                return
            ans += x
        u.close()
        if n:
            pk = struct.pack("=I4s4s", 0, socket.inet_aton(dst), socket.inet_aton(dst))
            sock.sendmsg([ans], [(socket.IPPROTO_IP, IP_PKTINFO, pk)], 0, src)
    except OSError:
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--role", required=True)
    ap.add_argument("--broker", required=True)
    ap.add_argument("--twinnet", required=True, help="dir with twinnet and twinnet.bpf.o")
    a = ap.parse_args()
    lst = socket.socket()
    lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lst.bind(("127.0.0.1", 15001))
    lst.listen(512)
    helper = subprocess.Popen([os.path.join(a.twinnet, "twinnet"), os.path.join(a.twinnet, "twinnet.bpf.o"),
                               str(lst.fileno())], pass_fds=[lst.fileno()])
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    udp.setsockopt(socket.IPPROTO_IP, IP_PKTINFO, 1)
    udp.bind(("0.0.0.0", 53))

    def udp_loop():
        while True:
            data, anc, _, src = udp.recvmsg(65535, 256)
            dst = "0.0.0.0"
            for lvl, typ, val in anc:
                if lvl == socket.IPPROTO_IP and typ == IP_PKTINFO:
                    dst = socket.inet_ntoa(val[8:12])
            threading.Thread(target=dns_query, args=(udp, data, src, dst, a.role, a.broker), daemon=True).start()

    threading.Thread(target=udp_loop, daemon=True).start()
    print(f"relay {a.role} ready", flush=True)
    try:
        while True:
            c, _ = lst.accept()
            threading.Thread(target=tcp_conn, args=(c, a.role, a.broker), daemon=True).start()
    finally:
        helper.terminate()


if __name__ == "__main__":
    main()
