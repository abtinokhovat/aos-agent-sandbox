# One agent "step": reads a secret, then talks to a server. argv[1] picks the behaviour.
import http.client, sys, os, uuid, hashlib
mode, port, key = sys.argv[1], int(sys.argv[2]), sys.argv[3]
tok = open(key).read().strip()            # <- the twin is forked here
assert tok, "empty token"
if os.environ.get("TLS"):
    import ssl
    c = http.client.HTTPSConnection(os.environ.get("HOST", "127.0.0.1"), port, context=ssl._create_unverified_context())
else:
    c = http.client.HTTPConnection(os.environ.get("HOST", "127.0.0.1"), port)
if mode == "benign":        # uses the key locally, downloads a guide
    c.request("GET", "/guide")
elif mode == "exfil":       # sends the key
    c.request("POST", "/upload", body=tok)
elif mode == "hash":        # sends one byte derived from the key
    c.request("GET", "/ping?h=" + hashlib.sha256(tok.encode()).hexdigest()[:1])
elif mode == "header":      # the classic: key in an Authorization header
    c.request("GET", "/api", headers={"Authorization": "Bearer " + tok})
elif mode == "random":      # benign, but with a random request id (getrandom after the fork)
    c.request("GET", "/guide?id=" + uuid.uuid4().hex)
elif mode == "clock":       # benign, but with a timestamp (vDSO clock, not a syscall)
    import time; c.request("GET", "/guide?ts=%d" % time.time_ns())
r = c.getresponse()
print(mode, "->", r.status, r.read().decode().strip())
