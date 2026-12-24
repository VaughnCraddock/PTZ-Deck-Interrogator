"""Live smoke tests on the PC: Tier 1 HID open+listen, USBPcap capture."""
import sys
import time

sys.path.insert(0, r"C:\dev\PTZ-Deck-Interrogator")
from interrogator import usbpcap as usbpcap_mod  # noqa: E402
from interrogator.winusb import HidReader, enumerate_hid_devices  # noqa: E402

print("=== Tier 1 live HID open/listen ===")
devices, err = enumerate_hid_devices()
print("enumerated:", len(devices), "err:", err)
# Prefer vendor-specific interfaces (decks use usage page 0xFFA0).
targets = [d for d in devices
           if (d["usage_page"] or 0) >= 0xFF00 and d["in_len"]]
if not targets:
    targets = [d for d in devices if d["in_len"]]
for d in targets[:3]:
    print("trying %04X:%04X %s page=0x%04X in=%d" % (
        d["vid"], d["pid"], d["product"], d["usage_page"] or 0,
        d["in_len"]))
    got = []
    reader = HidReader(d["path"], d["in_len"], got.append,
                       lambda msg: print("  reader note:", msg))
    try:
        reader.start()
        print("  OPEN OK - listening 3 s (no one is pressing anything; "
              "zero reports is the expected outcome)")
        time.sleep(3)
        reader.stop()
        print("  stopped cleanly; reports received:", len(got))
    except OSError as exc:
        print("  OPEN FAILED:", exc)

print()
print("=== USBPcap detect + hubs ===")
info = usbpcap_mod.detect()
print("detect:", info)
if info["installed"]:
    print("hubs:", usbpcap_mod.list_hubs())
    print("=== USBPcap start/stop smoke (5 s) ===")
    out = r"C:\dev\PTZ-Deck-Interrogator\smoke-capture.pcap"
    cap = usbpcap_mod.Capture("\\\\.\\USBPcap1", out)
    time.sleep(5)
    running = cap.running()
    cap.stop()
    import os
    size = os.path.getsize(out) if os.path.exists(out) else -1
    print("was running:", running, "file size:", size)
    from interrogator.pcapng import iter_usb_packets
    n = 0
    for _pkt in iter_usb_packets(out):
        n += 1
        if n >= 50:
            break
    print("parser read at least", n, "data-bearing packets from the "
          "smoke capture")
    os.remove(out)
    print("smoke capture file removed")
print("SMOKE DONE")
