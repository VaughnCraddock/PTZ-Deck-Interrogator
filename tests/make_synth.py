"""Build synthetic USBPcap pcapng files from the workspace tshark extracts,
so the parser + decoder can be tested without the 190 MB originals.
The payloads are the real captured bytes; only the container is rebuilt.
"""
import struct
import sys


def usbpcap_packet(ts, device, endpoint, transfer, payload, completion):
    # Real packed layout: headerLen@0 irpId@2 status@10 function@14
    # info@16 bus@17 device@19 endpoint@21 transfer@22 dataLength@23,
    # then one pad byte (headerLen reports 28).
    hdr = struct.pack("<HQIH", 28, 0x1000, 0, 0x0009)
    hdr += struct.pack("<BHHBBI", 1 if completion else 0, 1, device,
                       endpoint, transfer, len(payload))
    hdr += b"\x00"
    assert len(hdr) == 28, len(hdr)
    return (int(ts * 1e6), hdr + payload)


def write_pcapng(path, packets):
    out = bytearray()
    # SHB
    body = struct.pack("<IHHI", 0x1A2B3C4D, 1, 0, 0xFFFFFFFF)
    total = 12 + len(body)
    out += struct.pack("<II", 0x0A0D0D0A, total) + body + struct.pack("<I", total)
    # IDB linktype 249, snaplen 0
    body = struct.pack("<HHI", 249, 0, 0)
    total = 12 + len(body)
    out += struct.pack("<II", 0x00000001, total) + body + struct.pack("<I", total)
    for ticks, raw in packets:
        caplen = len(raw)
        pad = (4 - caplen % 4) % 4
        body = struct.pack("<IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF,
                           caplen, caplen) + raw + b"\x00" * pad
        total = 12 + len(body)
        out += struct.pack("<II", 0x00000006, total) + body + \
            struct.pack("<I", total)
    with open(path, "wb") as fh:
        fh.write(out)


def ctrl_setup(device, wvalue, wlength, brequest=6, bm=0x80):
    setup = struct.pack("<BBHHH", bm, brequest, wvalue, 0x0409
                        if (wvalue >> 8) == 3 else 0, wlength)
    return setup


def enumeration_packets(device, t0=1.0):
    pkts = []
    dev_desc = struct.pack("<BBHBBBBHHHBBBB", 18, 1, 0x0200, 0, 0, 0, 64,
                           0x5548, 0x1001, 0x0100, 1, 2, 3, 1)
    cfg = bytearray()
    cfg += struct.pack("<BBHBBBBB", 9, 2, 48, 2, 1, 0, 0x80, 0x32)
    cfg += bytes([9, 4, 0, 0, 2, 3, 0, 0, 0])
    cfg += bytes([7, 5, 0x03, 3]) + struct.pack("<H", 1024) + bytes([0])
    cfg += bytes([7, 5, 0x82, 3]) + struct.pack("<H", 512) + bytes([0])
    cfg += bytes([9, 4, 1, 0, 1, 3, 1, 1, 0])
    cfg += bytes([7, 5, 0x81, 3]) + struct.pack("<H", 8) + bytes([10])
    assert len(cfg) == 48, len(cfg)

    def string_desc(text):
        raw = text.encode("utf-16-le")
        return struct.pack("<BB", 2 + len(raw), 3) + raw

    t = t0
    for wvalue, payload in ((0x0100, dev_desc), (0x0200, bytes(cfg)),
                            (0x0301, string_desc("Mirabox")),
                            (0x0302, string_desc("Stream Dock N3")),
                            (0x0303, string_desc("81D0DA780942"))):
        # IN control transfer: setup packet carries endpoint 0x80 too
        pkts.append(usbpcap_packet(t, device, 0x80, 2,
                                   ctrl_setup(device, wvalue, len(payload)),
                                   completion=False))
        t += 0.001
        pkts.append(usbpcap_packet(t, device, 0x80, 2, payload,
                                   completion=True))
        t += 0.001
    return pkts


def load_out4(path):
    rows = []
    for line in open(path):
        p = line.rstrip("\n").split("\t")
        if len(p) >= 3 and p[2]:
            rows.append((float(p[0]), bytes.fromhex(p[2])))
    return rows


def load_in(path, with_addr=False):
    rows = []
    for line in open(path):
        p = line.rstrip("\n").split("\t")
        if with_addr:
            if len(p) >= 4 and p[3]:
                rows.append((float(p[0]), bytes.fromhex(p[3])))
        else:
            if len(p) >= 2 and p[1]:
                rows.append((float(p[0]), bytes.fromhex(p[1])))
    return rows


if __name__ == "__main__":
    ext = sys.argv[1]  # capture-2026-12-22 dir
    # Synthetic capture 4: enumeration at addr 30 + out4 + in4
    pkts = enumeration_packets(30, t0=50.0)
    for ts, payload in load_out4(ext + "/deck-out4.txt"):
        pkts.append(usbpcap_packet(ts, 30, 0x03, 1, payload,
                                   completion=False))
    for ts, payload in load_in(ext + "/deck-in4.txt"):
        pkts.append(usbpcap_packet(ts, 30, 0x82, 1, payload,
                                   completion=True))
    pkts.sort(key=lambda x: x[0])
    write_pcapng("/tmp/synth-capture4.pcapng", pkts)

    # Synthetic capture 3: enumeration at addr 29 + labeled IN reports
    pkts = enumeration_packets(29, t0=1.0)
    for ts, payload in load_in(ext + "/deck-keys3-labeled-test.txt",
                               with_addr=True):
        pkts.append(usbpcap_packet(ts, 29, 0x82, 1, payload,
                                   completion=True))
    pkts.sort(key=lambda x: x[0])
    write_pcapng("/tmp/synth-capture3.pcapng", pkts)
    print("wrote /tmp/synth-capture4.pcapng and /tmp/synth-capture3.pcapng")
