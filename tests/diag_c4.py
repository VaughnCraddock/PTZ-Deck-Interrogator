"""Find where the CRT/JPEG traffic actually lives in capture 4."""
import sys
from collections import Counter

sys.path.insert(0, r"C:\dev\PTZ-Deck-Interrogator")
from interrogator import pcapng  # noqa: E402
from interrogator.decode import scan_devices, pick_deck, _score_candidates  # noqa: E402

path = sys.argv[1]

devices = scan_devices(path)
print("scan_devices:")
for addr, d in sorted(devices.items()):
    if "vid" in d:
        print("  addr=%s vid=0x%04x pid=0x%04x serial=%r ifaces=%s" % (
            addr, d["vid"], d["pid"], d.get("serial"),
            [(i["number"], [(hex(e["address"]), e["max_packet"])
                             for e in i["endpoints"]])
             for i in d.get("interfaces", [])]))
deck = pick_deck(devices)
print("pick_deck ->", deck and (deck["address"], hex(deck["vid"])))

cands = [d["address"] for d in devices.values()
         if d.get("vid") == 0x5548 and d.get("pid") == 0x1001]
print("N3 candidates:", cands)
if len(cands) > 1:
    print("scores:", _score_candidates(path, cands))

# Raw hunt: bypass the phase filter entirely by re-reading packets and
# inspecting every payload regardless of direction handling.
import struct  # noqa: E402

found = Counter()
examples = {}
for ts, linktype, raw in pcapng._iter_pcapng(path):
    if linktype != 249 or len(raw) < 28:
        continue
    hlen = struct.unpack_from("<H", raw, 0)[0]
    info = raw[16]
    dev = struct.unpack_from("<H", raw, 19)[0]
    ep, tr = raw[21], raw[22]
    dlen = struct.unpack_from("<I", raw, 23)[0]
    payload = raw[hlen:hlen + dlen]
    if not payload:
        continue
    tag = None
    if payload[:3] == b"CRT":
        tag = "CRT"
    elif payload[:2] == b"\xff\xd8":
        tag = "JPEG"
    elif payload[:3] == b"ACK":
        tag = "ACK"
    if tag:
        key = (tag, dev, ep, tr, info & 1)
        found[key] += 1
        examples.setdefault(key, (ts, payload[:20].hex()))
print("raw payload hunt (tag, dev, ep, transfer, phase) -> count:")
for key, n in sorted(found.items()):
    print("  ", key, n, examples[key])
