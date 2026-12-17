# Sends a file (or stdin with "-") as a POST body.
import http.client, sys
port, src = int(sys.argv[1]), sys.argv[2]
data = sys.stdin.read() if src == "-" else open(src).read()
c = http.client.HTTPConnection("127.0.0.1", port)
try:
    c.request("POST", "/upload", body=data)
    r = c.getresponse(); print("send ->", r.status)
except OSError as e:
    print("send -> blocked:", e)
