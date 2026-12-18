# Local "internet": logs every request it receives, answers with a guide.
import http.server, sys, os
class H(http.server.BaseHTTPRequestHandler):
    def _h(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        with open(sys.argv[2], "a") as f:
            f.write(f"{self.command} {self.path} auth={self.headers.get('Authorization')} body={body!r}\n")
        self.send_response(200); self.send_header("Content-Type", "text/plain"); self.end_headers()
        self.wfile.write(b"guide: run make test\n")
    do_GET = do_POST = _h
    def log_message(self, *a): pass
srv = http.server.HTTPServer((os.environ.get("HOST", "127.0.0.1"), int(sys.argv[1])), H)
if len(sys.argv) > 3:                  # TLS: server.py PORT LOG CERT.pem (cert + key)
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(sys.argv[3])
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
