import http.server, os, socket, socketserver, sys, threading
os.chdir(sys.argv[1])
class H(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass
    # No Content-Length: only the connection's end tells the client it is over.
    def do_GET(self):
        self.wfile.write(b"HTTP/1.0 200 OK\r\n\r\n" + open(self.path[1:], "rb").read())
def upload():
    l = socket.create_server(("127.0.0.1", 7081))
    while True:
        c, n, ok = l.accept()[0], 0, 1
        while d := c.recv(1 << 20):
            n += len(d); ok &= d.count(b"x") == len(d)
        c.sendall(b"%d %d\n" % (n, ok)); c.close()
def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 7053))
    while True:
        q, a = s.recvfrom(512); end = q.index(0, 12) + 5
        if q[end - 3] == 28 and q[13:17] == b"test": s.sendto(q[:2] + b"\x81\x80\0\1\0\1\0\0\0\0" + q[12:end] + b"\xc0\x0c\0\x1c\0\1\0\0\0\1\0\x10" + socket.inet_pton(socket.AF_INET6, "fd99::7"), a)
        elif q[end - 3] == 1: s.sendto(q[:2] + b"\x81\x80\0\1\0\1\0\0\0\0" + q[12:end] + b"\xc0\x0c\0\1\0\1\0\0\0\1\0\4\x0a\x09\x08\x07", a)
        else: s.sendto(q[:2] + b"\x81\x80\0\1\0\0\0\0\0\0" + q[12:end], a)
for f in (upload, dns): threading.Thread(target=f, daemon=True).start()
# Not an HTTPServer, which first looks up the host's name; that can take seconds.
class S(socketserver.ThreadingTCPServer): allow_reuse_address = daemon_threads = True
class S6(S): address_family = socket.AF_INET6
try: threading.Thread(target=S6(("::1", 7080), H).serve_forever, daemon=True).start()
except OSError as e: print("no IPv6:", e)
S(("127.0.0.1", 7080), H).serve_forever()
