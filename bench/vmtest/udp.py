"""Tests a forwarded UDP port that leads to nbench's echo: udp.py PORT"""
import socket, sys
clients = []
for i in range(3):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("127.0.0.1", int(sys.argv[1])))
    s.settimeout(0.2)
    clients.append(s)
answers = 0
for n in range(100):
    for i, s in enumerate(clients):
        s.send(b"%d %d " % (i, n) + b"x" * (n * 14))
    for i, s in enumerate(clients):
        try:
            d = s.recv(9000)
            while not d.startswith(b"%d %d " % (i, n)):  # one that was late
                assert d.startswith(b"%d " % i), d[:20]
                d = s.recv(9000)
            assert len(d) == len(b"%d %d " % (i, n)) + n * 14
            answers += 1
        except TimeoutError:
            pass
print("ok udp forward" if answers > 290 else "FAIL udp forward", answers, "of 300 answers")
