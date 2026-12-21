#!/usr/bin/env python3
"""A DNS server that answers every query with SERVFAIL and logs each query name, one
per line, to stdout. Used by egress.py to show which names the proxy looks up."""
import socket
import sys

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", 53))
print("listening", flush=True)
while True:
    data, peer = sock.recvfrom(4096)
    if len(data) < 12:
        continue
    labels, i = [], 12
    while i < len(data) and data[i] != 0 and len(labels) < 64:
        n = data[i]
        labels.append(data[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    print("query " + ".".join(labels).lower(), flush=True)
    # Same id, QR=1, RD copied, RA=1, RCODE=2 (SERVFAIL); the question is echoed back.
    flags = bytes([0x80 | (data[2] & 0x01), 0x82])
    reply = data[:2] + flags + data[4:6] + b"\x00\x00\x00\x00\x00\x00" + data[12:i + 5]
    sock.sendto(reply, peer)
    sys.stdout.flush()
