import os
import sys
import time

sys.path.insert(0, r"C:\dev\PTZ-Deck-Interrogator")
from interrogator import usbpcap as u  # noqa: E402

out = r"C:\dev\PTZ-Deck-Interrogator\smoke2.pcap"
cap = u.Capture("\\\\.\\USBPcap1", out)
time.sleep(4)
cap.stop()
print("stopped; size:", os.path.getsize(out))
with open(out, "rb") as fh:
    head = fh.read(24)
print("first 24 bytes:", head.hex())
