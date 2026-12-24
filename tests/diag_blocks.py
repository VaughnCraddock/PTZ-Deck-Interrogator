"""Dump pcapng block structure + first packets' raw hex for eyeball alignment."""
import struct
import sys
from collections import Counter

path = sys.argv[1]
endian = "<"
interfaces = {}
blocks = Counter()
epb_seen = 0
with open(path, "rb") as fh:
    while True:
        head = fh.read(8)
        if len(head) < 8:
            break
        btype, blen = struct.unpack(endian + "II", head)
        if blen < 12:
            print("bad block len", blen)
            break
        body = fh.read(blen - 12)
        fh.read(4)
        blocks[btype] += 1
        if btype == 0x0A0D0D0A:
            magic = struct.unpack(endian + "I", body[0:4])[0]
            print("SHB magic=0x%08x version=%d.%d" % (
                magic, struct.unpack(endian + "H", body[4:6])[0],
                struct.unpack(endian + "H", body[6:8])[0]))
            interfaces = {}
        elif btype == 0x00000001:
            linktype = struct.unpack(endian + "H", body[0:2])[0]
            print("IDB #%d linktype=%d snaplen=%d options=%s" % (
                len(interfaces), linktype,
                struct.unpack(endian + "I", body[4:8])[0],
                body[8:40].hex()))
            interfaces[len(interfaces)] = linktype
        elif btype == 0x00000006 and epb_seen < 4:
            if_id, hi, lo, caplen, plen = struct.unpack(
                endian + "IIIII", body[0:20])
            raw = body[20:20 + caplen]
            print("EPB if=%d ts=%.6f caplen=%d raw[:64]=%s" % (
                if_id, ((hi << 32) | lo) * 1e-6, caplen, raw[:64].hex()))
            epb_seen += 1
print("block types:", {hex(k): v for k, v in blocks.items()})
print("interfaces:", interfaces)
