"""Diagnose real USBPcap packet shapes: dump control-transfer internals."""
import struct
import sys
from collections import Counter

sys.path.insert(0, r"C:\dev\PTZ-Deck-Interrogator")
from interrogator import pcapng  # noqa: E402


def raw_packets(path, limit=400000):
    """Re-parse with full header fields exposed."""
    count = 0
    for ts, linktype, raw in pcapng._iter_pcapng(path):
        if linktype != 249 or len(raw) < 28:
            continue
        hlen = struct.unpack_from("<H", raw, 0)[0]
        irp = struct.unpack_from("<Q", raw, 2)[0]
        status = struct.unpack_from("<I", raw, 10)[0]
        func = struct.unpack_from("<H", raw, 14)[0]
        info = raw[16]
        bus, dev = struct.unpack_from("<HH", raw, 18)
        ep, tr = raw[22], raw[23]
        dlen = struct.unpack_from("<I", raw, 24)[0]
        payload = raw[hlen:hlen + dlen]
        yield ts, irp, status, func, info, dev, ep, tr, payload
        count += 1
        if count >= limit:
            return


def main(path):
    types = Counter()
    ctrl_shapes = Counter()
    shown = 0
    vidpid_hits = 0
    for ts, irp, status, func, info, dev, ep, tr, payload in \
            raw_packets(path):
        types[tr] += 1
        if tr == 2:
            ctrl_shapes[(ep, info & 1, len(payload))] += 1
            if shown < 25 and payload:
                print("CTRL t=%.3f dev=%d ep=0x%02x info=%d func=0x%04x "
                      "status=0x%x len=%d head=%s" % (
                          ts, dev, ep, info & 1, func, status,
                          len(payload), payload[:16].hex()))
                shown += 1
        if len(payload) >= 18 and payload[0] == 18 and payload[1] == 1 \
                and payload[8:12] == b"\x48\x55\x01\x10":
            vidpid_hits += 1
            if vidpid_hits <= 3:
                print("DEVICE-DESC t=%.3f dev=%d ep=0x%02x info=%d "
                      "len=%d" % (ts, dev, ep, info & 1, len(payload)))
    print("transfer types:", dict(types))
    print("control shapes (ep, phase, payloadlen) top:",
          ctrl_shapes.most_common(12))
    print("device-descriptor payloads seen:", vidpid_hits)


if __name__ == "__main__":
    main(sys.argv[1])
