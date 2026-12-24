"""Tier 2 offline decode: turn a USBPcap capture into a deck profile.

Two streaming passes over the capture:
1. Identity pass - control transfers only: device/config/string
   descriptors per USB device address, so the deck can be picked out of
   everything else on the hub (privacy rule: only the chosen deck's
   traffic is decoded into the package).
2. Decode pass - the chosen device's interrupt traffic: host commands,
   image uploads, input reports.
"""

from collections import Counter

from . import pcapng
from .deckproto import parse_in_report, parse_out_report, jpeg_dimensions


# ---------------------------------------------------------------- identity

def _parse_config_descriptor(data):
    interfaces = []
    cur = None
    i = 0
    while i + 2 <= len(data):
        blen, btype = data[i], data[i + 1]
        if blen < 2:
            break
        if btype == 4 and blen >= 9:  # INTERFACE
            cur = {
                "number": data[i + 2],
                "alt": data[i + 3],
                "class": data[i + 5],
                "subclass": data[i + 6],
                "protocol": data[i + 7],
                "endpoints": [],
            }
            if cur["alt"] == 0:
                interfaces.append(cur)
        elif btype == 5 and blen >= 7 and cur is not None:  # ENDPOINT
            addr = data[i + 2]
            cur["endpoints"].append({
                "address": addr,
                "direction": "in" if addr & 0x80 else "out",
                "type": {0: "control", 1: "isochronous", 2: "bulk",
                         3: "interrupt"}[data[i + 3] & 0x03],
                "max_packet": int.from_bytes(data[i + 4:i + 6], "little"),
            })
        i += blen
    return interfaces


def scan_devices(path):
    """Pass 1: map USB device address -> identity from descriptors."""
    devices = {}
    pending_setup = {}  # device -> FIFO of setup bytes awaiting data
    for pkt in pcapng.iter_usb_packets(path):
        if pkt.transfer != pcapng.T_CONTROL:
            continue
        dev = devices.setdefault(pkt.device, {"address": pkt.device})
        if pkt.is_setup:
            pending_setup.setdefault(pkt.device, []).append(pkt.payload)
            continue
        if not (pkt.endpoint & 0x80):
            continue
        queue = pending_setup.get(pkt.device)
        if not queue:
            continue
        setup = queue.pop(0)
        if len(setup) < 8:
            continue
        bm, breq = setup[0], setup[1]
        wvalue = int.from_bytes(setup[2:4], "little")
        data = pkt.payload
        # The SETUP's wValue names the descriptor type and index
        # authoritatively; trusting data[1] instead mispairs when a
        # HID report descriptor (whose byte 1 is arbitrary) is fetched.
        if breq == 6 and (bm & 0x60) == 0 and len(data) >= 2:
            dtype = (wvalue >> 8) & 0xFF
            if dtype == 1 and len(data) >= 18:  # DEVICE
                dev["vid"] = int.from_bytes(data[8:10], "little")
                dev["pid"] = int.from_bytes(data[10:12], "little")
                dev["usb_version"] = "%x.%02x" % (data[3], data[2])
                dev["i_manufacturer"] = data[14]
                dev["i_product"] = data[15]
                dev["i_serial"] = data[16]
            elif dtype == 2:  # CONFIGURATION
                dev["interfaces"] = _parse_config_descriptor(data)
            elif dtype == 3:  # STRING
                idx = wvalue & 0xFF
                try:
                    text = data[2:].decode("utf-16-le").strip("\x00")
                except UnicodeDecodeError:
                    text = ""
                dev.setdefault("strings", {})[idx] = text
        elif breq == 1 and bm == 0xA1:  # GET_REPORT (family VER probe)
            try:
                text = data.rstrip(b"\x00").decode("ascii")
                if text and all(32 <= ord(c) < 127 for c in text):
                    dev["firmware"] = text
            except UnicodeDecodeError:
                pass
    for dev in devices.values():
        strings = dev.get("strings", {})
        for field, idxkey in (("manufacturer", "i_manufacturer"),
                              ("product", "i_product"),
                              ("serial", "i_serial")):
            idx = dev.get(idxkey)
            if idx and idx in strings:
                dev[field] = strings[idx]
    return devices


def pick_deck(devices):
    """Choose the most deck-like device: known identity plus a big
    interrupt OUT pipe (the family's 1024-byte command channel)."""
    best, best_score = None, -1
    for dev in devices.values():
        if "vid" not in dev:
            continue
        score = 0
        for iface in dev.get("interfaces", []):
            for ep in iface["endpoints"]:
                if ep["type"] == "interrupt" and ep["direction"] == "out" \
                        and ep["max_packet"] >= 512:
                    score += 10
                if ep["type"] == "interrupt" and ep["direction"] == "in" \
                        and ep["max_packet"] >= 256:
                    score += 5
        if score > best_score:
            best, best_score = dev, score
    return best


# ------------------------------------------------------------------ decode

class DecodeResult:
    def __init__(self):
        self.identity = {}
        self.interfaces = []
        self.out_events = []      # decoded host->deck events, ts ordered
        self.out_lines = []       # evidence: (ts, ep, payload)
        self.in_reports = []      # decoded input reports
        self.in_lines = []        # evidence: (ts, ep, payload)
        self.images = []          # reassembled uploads {key, data, dims}
        self.histogram = Counter()
        self.init_recipe = []     # ordered step dicts
        self.keep_alive = None    # {command, intervals, median}
        self.input_map = []       # derived from in_reports
        self.observations = []


def _score_candidates(path, addresses):
    """Light pass: score each candidate address by deck-like traffic
    (CRT commands out, ACK reports in). A replug capture holds two
    addresses for one physical deck - the live one wins by traffic."""
    scores = {a: 0 for a in addresses}
    for pkt in pcapng.iter_usb_packets(path):
        if pkt.device not in scores or \
                pkt.transfer != pcapng.T_INTERRUPT:
            continue
        if pkt.endpoint & 0x80:
            if pkt.payload[:3] == b"ACK":
                scores[pkt.device] += 2
        else:
            scores[pkt.device] += 10 if pkt.payload[:3] == b"CRT" else 1
    return scores


def decode_capture(path, device_address=None):
    devices = scan_devices(path)
    deck = None
    if device_address is not None:
        deck = devices.get(device_address)
    if deck is None:
        deck = pick_deck(devices)
    if deck is None:
        raise ValueError("No deck-like device found in capture")
    # One physical deck can own several addresses in one capture (it
    # re-enumerates on replug - capture 4: 29 before, 30 after). Pick
    # the address that actually carries the conversation.
    candidates = [d for d in devices.values()
                  if d.get("vid") == deck.get("vid")
                  and d.get("pid") == deck.get("pid")]
    if len(candidates) > 1:
        scores = _score_candidates(path, [d["address"]
                                          for d in candidates])
        winner = max(candidates, key=lambda d: scores[d["address"]])
        merged = dict(deck)
        for key, value in winner.items():
            if value or key not in merged:
                merged[key] = value
        deck = merged
    addr = deck["address"]

    res = DecodeResult()
    res.identity = {
        "vid": deck.get("vid"), "pid": deck.get("pid"),
        "manufacturer": deck.get("manufacturer"),
        "product": deck.get("product"),
        "serial": deck.get("serial"),
        "firmware": deck.get("firmware"),
        "bus_address": addr,
    }
    res.interfaces = deck.get("interfaces", [])

    upload = None  # in-progress BAT upload {key, want, buf, ts}
    for pkt in pcapng.iter_usb_packets(path):
        if pkt.device != addr or pkt.transfer != pcapng.T_INTERRUPT:
            continue
        if pkt.endpoint & 0x80:
            rep = parse_in_report(pkt.payload)
            res.in_lines.append((pkt.ts, pkt.endpoint, pkt.payload))
            if rep is not None:
                rep = dict(rep)
                rep["ts"] = pkt.ts
                res.in_reports.append(rep)
            continue
        res.out_lines.append((pkt.ts, pkt.endpoint, pkt.payload))
        ev = parse_out_report(pkt.payload)
        if ev["kind"] == "command":
            res.histogram[ev["name"]] += 1
            if ev["name"] == "BAT":
                upload = {"key": ev["key"], "want": ev["jpeg_length"],
                          "buf": bytearray(), "ts": pkt.ts}
                res.out_events.append({
                    "ts": pkt.ts, "kind": "upload_start",
                    "name": "BAT", "key": ev["key"],
                    "jpeg_length": ev["jpeg_length"]})
            else:
                step = {"ts": pkt.ts, "kind": "command", "name": ev["name"]}
                for k in ("value", "key", "disconnect"):
                    if k in ev:
                        step[k] = ev[k]
                res.out_events.append(step)
                if ev["name"] == "STP" and upload is not None:
                    data = bytes(upload["buf"][:upload["want"]])
                    res.images.append({
                        "key": upload["key"], "data": data,
                        "declared_length": upload["want"],
                        "dims": jpeg_dimensions(data),
                        "ts": upload["ts"]})
                    upload = None
        else:
            res.histogram["(image data)"] += 1
            if upload is not None:
                upload["buf"] += pkt.payload

    _derive_recipe(res)
    _derive_input_map(res)
    return res


def _derive_recipe(res):
    """Init recipe = the ordered host steps from the first command until
    the pattern starts repeating (second upload round) or keep-alives
    begin."""
    steps = []
    seen_upload_keys = []
    t0 = None
    for ev in res.out_events:
        if t0 is None:
            t0 = ev["ts"]
        if ev["kind"] == "upload_start":
            if ev["key"] in seen_upload_keys:
                res.observations.append(
                    "Upload round repeats at t+%.3f s (host re-sent the "
                    "key images); recipe below is the first round."
                    % (ev["ts"] - t0))
                break
            seen_upload_keys.append(ev["key"])
            steps.append({"t_offset": round(ev["ts"] - t0, 6),
                          "step": "Upload key image",
                          "command": "BAT",
                          "key": ev["key"],
                          "jpeg_length": ev["jpeg_length"],
                          "commit": "STP"})
        else:
            if ev["name"] == "CONNECT":
                break
            if ev["name"] == "STP":
                continue  # folded into the upload step
            detail = ""
            if ev["name"] == "LIG":
                detail = "brightness %d" % ev.get("value", -1)
            elif ev["name"] == "CLE":
                detail = "all keys" if ev.get("key") == 0xFF \
                    else "key %s" % ev.get("key")
            steps.append({"t_offset": round(ev["ts"] - t0, 6),
                          "step": ev["name"], "command": ev["name"],
                          "detail": detail})
    res.init_recipe = steps

    connects = [ev["ts"] for ev in res.out_events
                if ev.get("name") == "CONNECT"]
    if len(connects) >= 2:
        intervals = [round(b - a, 3)
                     for a, b in zip(connects, connects[1:])]
        ordered = sorted(intervals)
        n = len(ordered)
        median = ordered[n // 2] if n % 2 else \
            round((ordered[n // 2 - 1] + ordered[n // 2]) / 2, 3)
        res.keep_alive = {"command": "CONNECT", "count": len(connects),
                          "intervals_s": intervals, "median_s": median}
    elif len(connects) == 1:
        res.keep_alive = {"command": "CONNECT", "count": 1,
                          "intervals_s": [], "median_s": None}


def _derive_input_map(res):
    by_code = {}
    for rep in res.in_reports:
        slot = by_code.setdefault(
            rep["code"], {"code": rep["code"], "states": set(), "count": 0})
        slot["states"].add(rep["state"])
        slot["count"] += 1
    entries = []
    for code in sorted(by_code):
        slot = by_code[code]
        states = slot["states"]
        if 1 in states:
            kind = "press_release"
        elif states == {0}:
            kind = "rotation_or_release_only"
        else:
            kind = "other"
        entries.append({
            "code": code, "states": sorted(states),
            "count": slot["count"], "kind": kind})
    res.input_map = entries
