"""Streaming pcapng / classic-pcap reader for USBPcap captures.

Yields data-bearing USB packets only, with the USBPcap submit/completion
phase rule applied:

- OUT endpoints (bit7 clear): the payload rides the *submit* packet
  (irp_info bit0 = 0).
- IN endpoints (bit7 set): the payload rides the *completion* packet
  (irp_info bit0 = 1).
- Control endpoint 0: the 8-byte SETUP rides the submit packet; the data
  stage of an IN control transfer rides the completion packet.

This mirrors how Wireshark presents usbhid.data for these captures, and is
validated against the tshark extracts of the 2026-12-22 N3 captures.
"""

import struct

LINKTYPE_USBPCAP = 249

# USBPcap transfer types
T_ISO, T_INTERRUPT, T_CONTROL, T_BULK = 0, 1, 2, 3
TRANSFER_NAMES = {0: "isochronous", 1: "interrupt", 2: "control", 3: "bulk"}


class UsbPacket:
    __slots__ = ("ts", "bus", "device", "endpoint", "transfer", "payload",
                 "is_setup")

    def __init__(self, ts, bus, device, endpoint, transfer, payload,
                 is_setup=False):
        self.ts = ts                # float seconds (capture clock)
        self.bus = bus
        self.device = device        # USB device address on the bus
        self.endpoint = endpoint    # raw endpoint byte (bit7 = IN)
        self.transfer = transfer
        self.payload = payload      # bytes, data phase only
        self.is_setup = is_setup    # control SETUP stage packet

    @property
    def direction_in(self):
        return bool(self.endpoint & 0x80)

    def __repr__(self):
        return ("<UsbPacket t=%.6f dev=%d ep=0x%02x %s %dB>" %
                (self.ts, self.device, self.endpoint,
                 TRANSFER_NAMES.get(self.transfer, "?"), len(self.payload)))


def _usbpcap_parse(raw, ts):
    """Parse one USBPcap packet body. Returns UsbPacket or None."""
    if len(raw) < 28:
        return None
    header_len = struct.unpack_from("<H", raw, 0)[0]
    if header_len < 27 or header_len > len(raw):
        return None
    # Real USBPcap packed layout (verified byte-by-byte against a
    # Wireshark-saved capture): headerLen@0, irpId@2, status@10,
    # function@14, info@16, bus@17, device@19, endpoint@21,
    # transfer@22, dataLength@23; header is 27 bytes, headerLen
    # reports 28 with padding.
    info = raw[16]
    bus, device = struct.unpack_from("<HH", raw, 17)
    endpoint = raw[21]
    transfer = raw[22]
    data_len = struct.unpack_from("<I", raw, 23)[0]
    payload = raw[header_len:header_len + data_len]
    if not payload:
        return None
    phase_in = bool(info & 0x01)  # 0 = submit (down), 1 = completion (up)
    if transfer == T_CONTROL:
        # The SETUP stage is its own 8-byte packet on the submit phase.
        # Note the endpoint byte carries the transfer's direction (0x80
        # for IN transfers) even on the setup packet - verified against
        # a real Wireshark/USBPcap capture.
        if len(payload) == 8 and not phase_in:
            return UsbPacket(ts, bus, device, endpoint, transfer, payload,
                             is_setup=True)
        if endpoint & 0x80:
            # IN data stage arrives on completion
            if not phase_in:
                return None
            return UsbPacket(ts, bus, device, endpoint, transfer, payload)
        # OUT data stage rides the submit
        if phase_in:
            return None
        return UsbPacket(ts, bus, device, endpoint, transfer, payload)
    if endpoint & 0x80:
        if not phase_in:
            return None  # IN submit carries no data
    else:
        if phase_in:
            return None  # OUT completion carries no data
    return UsbPacket(ts, bus, device, endpoint, transfer, payload)


def _iter_pcapng(path):
    """Yield (ts, linktype, raw) for every packet in a pcapng file."""
    interfaces = {}  # id -> (linktype, ts_unit_seconds, ts_offset)
    endian = "<"
    with open(path, "rb") as fh:
        while True:
            head = fh.read(8)
            if len(head) < 8:
                return
            btype, blen = struct.unpack(endian + "II", head)
            if blen < 12:
                return
            body = fh.read(blen - 12)
            tail = fh.read(4)
            if len(body) < blen - 12 or len(tail) < 4:
                return
            if btype == 0x0A0D0D0A:  # Section Header
                magic = struct.unpack(endian + "I", body[0:4])[0]
                if magic == 0x1A2B3C4D:
                    endian = "<"
                elif magic == 0x4D3C2B1A:
                    endian = ">"
                interfaces = {}
            elif btype == 0x00000001:  # Interface Description
                linktype = struct.unpack(endian + "H", body[0:2])[0]
                unit = 1e-6
                offset = 0
                opts = body[8:]
                i = 0
                while i + 4 <= len(opts):
                    code, olen = struct.unpack(endian + "HH", opts[i:i + 4])
                    if code == 0:
                        break
                    val = opts[i + 4:i + 4 + olen]
                    if code == 9 and len(val) >= 1:  # if_tsresol
                        v = val[0]
                        unit = (2.0 ** -(v & 0x7F)) if (v & 0x80) \
                            else (10.0 ** -v)
                    elif code == 14 and len(val) >= 8:  # if_tssoffset
                        offset = struct.unpack(endian + "q", val[0:8])[0]
                    i += 4 + ((olen + 3) & ~3)
                interfaces[len(interfaces)] = (linktype, unit, offset)
            elif btype == 0x00000006:  # Enhanced Packet
                if_id, ts_hi, ts_lo, caplen = struct.unpack(
                    endian + "IIII", body[0:16])
                raw = body[20:20 + caplen]
                linktype, unit, offset = interfaces.get(
                    if_id, (LINKTYPE_USBPCAP, 1e-6, 0))
                ts = (((ts_hi << 32) | ts_lo) * unit) + offset
                yield ts, linktype, raw
            elif btype == 0x00000003:  # Simple Packet
                orig_len = struct.unpack(endian + "I", body[0:4])[0]
                linktype, unit, offset = interfaces.get(
                    0, (LINKTYPE_USBPCAP, 1e-6, 0))
                raw = body[4:4 + orig_len]
                yield 0.0, linktype, raw


def _iter_pcap(path):
    """Yield (ts, linktype, raw) for every packet in a classic pcap file."""
    with open(path, "rb") as fh:
        ghdr = fh.read(24)
        if len(ghdr) < 24:
            return
        magic = ghdr[0:4]
        # The magic's byte order in the file tells the file's endianness:
        # d4c3b2a1 stored = 0xa1b2c3d4 little-endian file, and so on.
        formats = {
            b"\xa1\xb2\xc3\xd4": (">", False),
            b"\xd4\xc3\xb2\xa1": ("<", False),
            b"\xa1\xb2\x3c\x4d": (">", True),
            b"\x4d\x3c\xb2\xa1": ("<", True),
        }
        if magic not in formats:
            return
        endian, nano = formats[magic]
        linktype = struct.unpack(endian + "I", ghdr[20:24])[0]
        while True:
            rec = fh.read(16)
            if len(rec) < 16:
                return
            ts_sec, ts_frac, incl, _orig = struct.unpack(
                endian + "IIII", rec)
            raw = fh.read(incl)
            if len(raw) < incl:
                return
            ts = ts_sec + ts_frac * (1e-9 if nano else 1e-6)
            yield ts, linktype, raw


def iter_usb_packets(path):
    """Stream data-bearing USB packets from a USBPcap capture file.

    Handles pcapng (what Wireshark saves) and classic pcap (what
    USBPcapCMD writes). Non-USBPcap linktypes are skipped.
    """
    with open(path, "rb") as fh:
        magic = fh.read(4)
    if magic == b"\x0a\x0d\x0d\x0a":
        gen = _iter_pcapng(path)
    else:
        gen = _iter_pcap(path)
    for ts, linktype, raw in gen:
        if linktype != LINKTYPE_USBPCAP:
            continue
        pkt = _usbpcap_parse(raw, ts)
        if pkt is not None:
            yield pkt
