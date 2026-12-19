#!/usr/bin/env python3
"""The player side of tests/windows-e2e.ps1, run on a machine outside the server (over ssh).

  player_probe.py probe <ip> <port>
      three UDP exchanges and one TCP connect; prints {"udp": [{"from": "ip:port" or null}, ...], "tcp": {...}}
  player_probe.py send <ip> <port> <text>
      one UDP datagram
  player_probe.py reply-to-hello <listen port> <seconds>
      waits for a datagram and answers its sender with b"spoof" (from the same port): an inbound packet that
      matches the flow the server's game just opened; prints {"got": bool}
"""
import json
import socket
import sys


def probe(ip, port):
    out = {"udp": [], "tcp": {}}
    for _ in range(3):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(2)
        u.sendto(b"probe", (ip, port))
        try:
            _, frm = u.recvfrom(2048)
            out["udp"].append({"from": "%s:%d" % frm})
        except OSError:
            out["udp"].append({"from": None})
    t = socket.socket()
    t.settimeout(3)
    try:
        t.connect((ip, port))
        out["tcp"] = {"connected": True}
    except OSError as e:
        out["tcp"] = {"connected": False, "error": str(e)}
    print(json.dumps(out))


def reply_to_hello(port, seconds):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("0.0.0.0", port))
    u.settimeout(seconds)
    try:
        _, frm = u.recvfrom(2048)
    except OSError:
        print(json.dumps({"got": False}))
        return
    for _ in range(5):
        u.sendto(b"spoof", frm)
    print(json.dumps({"got": True, "from": "%s:%d" % frm}))


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "probe":
        probe(sys.argv[2], int(sys.argv[3]))
    elif cmd == "send":
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(sys.argv[4].encode(), (sys.argv[2], int(sys.argv[3])))
    elif cmd == "reply-to-hello":
        reply_to_hello(int(sys.argv[2]), float(sys.argv[3]))
    else:
        sys.exit(__doc__)
