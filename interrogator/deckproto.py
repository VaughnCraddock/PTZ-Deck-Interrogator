"""Decoder for the Mirabox / VSDinside Stream Dock family wire protocol.

Everything here is grounded in the 2026-12-22 N3 captures and
PROTOCOL-BRIEF.md:

- Host -> deck reports are 1024 bytes: "CRT\\0\\0" + command word at
  offset 5, zero padded. LIG value at offset 10; CLE key at offset 11;
  BAT carries a big-endian 32-bit JPEG length at offsets 8..11 and the
  target key at offset 12; image chunks follow as bare 1024-byte reports;
  STP commits.
- Deck -> host reports are 512 bytes: "ACK" at 0..2, "OK" at 5..6,
  control code at byte 9, state at byte 10 (1 = press, 0 = release;
  rotation reports always carry state 0, one per detent).
"""

import re

CRT_PREFIX = b"CRT\x00\x00"
_OPCODE_RE = re.compile(rb"[A-Z]{2,7}")


def parse_out_report(data):
    """Classify one host->deck payload.

    Returns a dict: {kind: 'command', name, raw} with per-command fields,
    or {kind: 'data'} for image chunks / unknown payloads.
    """
    if len(data) >= 13 and data[0:5] == CRT_PREFIX:
        m = _OPCODE_RE.match(data, 5)
        name = m.group(0).decode("ascii") if m else "?"
        out = {"kind": "command", "name": name, "raw": data}
        if name == "BAT":
            out["jpeg_length"] = int.from_bytes(data[8:12], "big")
            out["key"] = data[12]
        elif name == "LIG":
            out["value"] = data[10]
        elif name == "CLE":
            if data[10:12] == b"DC":
                out["disconnect"] = True
            else:
                out["key"] = data[11]
        elif name == "MOD":
            out["value"] = data[10]
        return out
    return {"kind": "data", "raw": data}


def parse_in_report(data):
    """Decode one deck->host payload. Returns dict or None if not a
    recognisable input report."""
    if len(data) >= 11 and data[0:3] == b"ACK":
        return {
            "code": data[9],
            "state": data[10],
            "ok_marker": data[5:7] == b"OK",
            "raw": data,
        }
    return None


def jpeg_dimensions(data):
    """Return (width, height) from a JPEG's SOF marker, or None."""
    if len(data) < 4 or data[0:2] != b"\xff\xd8":
        return None
    i = 2
    while i + 9 < len(data):
        if data[i] != 0xFF:
            i += 1
            continue
        marker = data[i + 1]
        if marker in (0xC0, 0xC1, 0xC2):  # SOF0/1/2
            h = int.from_bytes(data[i + 5:i + 7], "big")
            w = int.from_bytes(data[i + 7:i + 9], "big")
            return (w, h)
        if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
            i += 2
            continue
        seglen = int.from_bytes(data[i + 2:i + 4], "big")
        if seglen < 2:
            return None
        i += 2 + seglen
    return None


def is_jpeg(data):
    return len(data) > 4 and data[0:2] == b"\xff\xd8" and \
        data.rstrip(b"\x00")[-2:] == b"\xff\xd9"
