"""Write a small pcap of TCP handshakes from known operating systems, to check lab.zeek offline.

    python3 syn_test_pcap.py out.pcap
    zeek -r out.pcap lab.zeek     # then read orig_syn / resp_syn in conn.log

Each SYN uses a real stack's defaults (window, scale, option order, TTL) as listed in p0f.fp.
"""

import struct
import sys

MSS = struct.pack("!BBH", 2, 4, 1460)
NOP, SOK, EOL = b"\x01", b"\x04\x02", b"\x00"
TS = struct.pack("!BBII", 8, 10, 12345, 0)


def ws(shift):
    return struct.pack("!BBB", 3, 3, shift)


# name: (client options, window, ttl, df), server answers from a Linux-like stack
HANDSHAKES = {
    "linux": (MSS + SOK + TS + NOP + ws(7), 64240, 64, True),
    "windows10": (MSS + NOP + ws(8) + NOP + NOP + SOK, 64240, 128, True),
    "macos": (MSS + NOP + ws(6) + NOP + NOP + TS + SOK + EOL, 65535, 64, True),
    "barebone": (b"", 8192, 255, False),
}


def checksum(data):
    data += b"\0" * (len(data) % 2)
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    return ~(s + (s >> 16)) & 0xFFFF


def packet(src, dst, sport, dport, flags, seq, ack, opts, win, ttl, df):
    opts += b"\0" * (-len(opts) % 4)
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, (5 + len(opts) // 4) << 4, flags, win, 0, 0) + opts
    pseudo = struct.pack("!4s4sBBH", src, dst, 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0x4000 if df else 0, ttl, 6, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return b"\x02\0\0\0\0\x02\x02\0\0\0\0\x01\x08\x00" + ip + tcp


def main(path):
    frames, t = [], 1_700_000_000
    server_opts = MSS + SOK + TS + NOP + ws(7)
    for n, (opts, win, ttl, df) in enumerate(HANDSHAKES.values(), start=1):
        client, server = bytes([10, 0, 0, n]), bytes([10, 0, 1, 1])
        sport = 40000 + n
        frames += [
            (t, packet(client, server, sport, 80, 0x02, 100, 0, opts, win, ttl - 1, df)),
            (t + 0.001, packet(server, client, 80, sport, 0x12, 500, 101, server_opts, 65160, 63, True)),
            (t + 0.002, packet(client, server, sport, 80, 0x10, 101, 501, TS if TS in opts else b"", win, ttl - 1, df)),
        ]
        t += 1
    with open(path, "wb") as out:
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, frame in frames:
            out.write(struct.pack("<IIII", int(ts), int(ts % 1 * 1e6), len(frame), len(frame)) + frame)


if __name__ == "__main__":
    main(sys.argv[1])
