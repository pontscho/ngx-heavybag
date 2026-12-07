#!/usr/bin/env python3
"""fake-dns.py - tiny table-driven UDP DNS responder for the heavybag tests.

Python 3 stdlib only. Binds 127.0.0.1 (never anything else) on --port, or on an
OS-chosen free port with --port 0, and writes the bound port to --port-file
once it is listening, so a runner can wait for that file and template it into
an nginx `resolver 127.0.0.1:<port>` line.

Table file (--table), one record per line, '#' comments; re-read whenever its
mtime changes, so a runner may edit it while the responder runs:

    PTR   66.249.66.10   crawl-66-249-66-10.googlebot.com
    A     crawl-66-249-66-10.googlebot.com   66.249.66.10
    AAAA  crawl-66-249-66-10.googlebot.com   2001:db8::10
    DROP  name                # never answer queries for this name (timeout)
    DELAY name  1.5           # answer queries for this name 1.5 s late

PTR lines take the IP; the responder derives the in-addr.arpa / ip6.arpa
owner name. A DROP / DELAY line takes a query NAME as sent on the wire (for a
PTR that is the reverse name, e.g. 14.66.249.66.in-addr.arpa; the IP form is
also accepted and converted).

Answers: records of the asked type -> NOERROR with them (TTL 1); the name
exists with other types only -> NOERROR / no data; unknown name -> NXDOMAIN.
Every received query is appended to --log as "<TYPE> <name>" (flushed per
line, dropped ones included) so a test can count the queries per name.

--blackhole-port-file: also open a loopback TCP listener that never accepts
(the kernel completes the handshake from the backlog, nothing is ever read or
answered) and publish its port there -- an upstream that hangs until its read
timeout, for tests that need a request to stay alive without any egress.
"""

import argparse
import ipaddress
import os
import select
import socket
import struct
import sys
import time

QTYPES = {1: "A", 12: "PTR", 28: "AAAA"}
TYPE_CODES = {v: k for k, v in QTYPES.items()}


def reverse_name(ip):
    return ipaddress.ip_address(ip).reverse_pointer.lower()


class Table:
    def __init__(self, path):
        self.path = path
        self.mtime = None
        self.records = {}      # (name, type) -> [rdata strings]
        self.names = set()
        self.drop = set()
        self.delay = {}        # name -> seconds

    def refresh(self):
        try:
            mtime = os.stat(self.path).st_mtime_ns
        except OSError:
            return
        if mtime == self.mtime:
            return
        self.mtime = mtime
        records, names, drop, delay = {}, set(), set(), {}
        with open(self.path, encoding="ascii") as fh:
            for raw in fh:
                line = raw.split("#", 1)[0].split()
                if not line:
                    continue
                kind = line[0].upper()
                if (kind == "DROP" and len(line) == 2) or (kind == "DELAY" and len(line) == 3):
                    name = line[1].lower().rstrip(".")
                    try:
                        name = reverse_name(name)
                    except ValueError:
                        pass
                    if kind == "DROP":
                        drop.add(name)
                    else:
                        delay[name] = float(line[2])
                    continue
                if kind not in TYPE_CODES or len(line) != 3:
                    continue
                owner, rdata = line[1].lower().rstrip("."), line[2]
                if kind == "PTR":
                    owner = reverse_name(owner)
                records.setdefault((owner, kind), []).append(rdata)
                names.add(owner)
        self.records, self.names, self.drop, self.delay = records, names, drop, delay


def encode_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        if label:
            out += bytes([len(label)]) + label.encode("ascii")
    return out + b"\x00"


def parse_question(pkt):
    """Return (qname, qtype, end offset of the question) or None."""
    off, labels = 12, []
    while True:
        if off >= len(pkt):
            return None
        ln = pkt[off]
        off += 1
        if ln == 0:
            break
        if ln & 0xC0 or off + ln > len(pkt):
            return None
        labels.append(pkt[off:off + ln].decode("ascii", "replace"))
        off += ln
    if off + 4 > len(pkt):
        return None
    qtype, _qclass = struct.unpack("!HH", pkt[off:off + 4])
    return ".".join(labels).lower(), qtype, off + 4


def build_answer(pkt, qend, rcode, answers):
    qid, flags = struct.unpack("!HH", pkt[:4])
    rd = flags & 0x0100
    hdr = struct.pack("!HHHHHH", qid, 0x8000 | 0x0400 | rd | 0x0080 | rcode,
                      1, len(answers), 0, 0)
    body = pkt[12:qend]
    for rtype, rdata in answers:
        body += struct.pack("!HHHIH", 0xC00C, rtype, 1, 1, len(rdata)) + rdata
    return hdr + body


def answer_for(table, qname, qtype):
    tname = QTYPES.get(qtype)
    out = []
    for rdata in table.records.get((qname, tname), []) if tname else []:
        if tname == "PTR":
            out.append((qtype, encode_name(rdata)))
        elif tname == "A":
            out.append((qtype, socket.inet_pton(socket.AF_INET, rdata)))
        else:
            out.append((qtype, socket.inet_pton(socket.AF_INET6, rdata)))
    if out:
        return 0, out
    return (0 if qname in table.names else 3), []


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--port-file", required=True)
    ap.add_argument("--table", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--blackhole-port-file")
    args = ap.parse_args()

    table = Table(args.table)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", args.port))

    hole = None
    if args.blackhole_port_file:
        hole = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        hole.bind(("127.0.0.1", 0))
        hole.listen(64)        # never accept()ed: connections sit in the backlog
        write_port(args.blackhole_port_file, hole.getsockname()[1])

    write_port(args.port_file, sock.getsockname()[1])

    log = open(args.log, "a", encoding="ascii", buffering=1)
    pending = []               # [(due, packet, peer)] for DELAY names

    while True:
        timeout = None
        if pending:
            timeout = max(0.0, min(p[0] for p in pending) - time.monotonic())
        ready, _, _ = select.select([sock], [], [], timeout)

        now = time.monotonic()
        for item in [p for p in pending if p[0] <= now]:
            pending.remove(item)
            sock.sendto(item[1], item[2])

        if not ready:
            continue
        pkt, peer = sock.recvfrom(4096)
        if len(pkt) < 12:
            continue
        q = parse_question(pkt)
        if q is None:
            continue
        qname, qtype, qend = q
        table.refresh()
        log.write("%s %s\n" % (QTYPES.get(qtype, str(qtype)), qname))
        if qname in table.drop:
            continue
        rcode, answers = answer_for(table, qname, qtype)
        reply = build_answer(pkt, qend, rcode, answers)
        if qname in table.delay:
            pending.append((now + table.delay[qname], reply, peer))
            continue
        sock.sendto(reply, peer)


def write_port(path, port):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="ascii") as fh:
        fh.write("%d\n" % port)
    os.replace(tmp, path)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
