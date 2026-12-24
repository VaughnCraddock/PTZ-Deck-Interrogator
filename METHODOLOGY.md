# Macro Controller Protocol-Hunt Methodology

Purpose: given ANY new macro deck / control surface we have never driven before, work out what every button, knob, and display does at the wire level, so we can write our own driver (ESP32 or otherwise) for it. Distilled from the Stream Dock N3 hunt, 2026-12-22. Rule zero: **evidence over documentation** — vendor claims and open-source drivers are hypotheses; the capture is the truth; a replay that works is the proof.

## Toolkit (Windows capture PC)

Install once, reuse for every board:

1. **Wireshark + USBPcap** — tick USBPcap on the installer's components page; reboot after install. Gives `tshark`/`capinfos` (under `C:\Program Files\Wireshark`) and the `\\.\USBPcapN` capture interfaces (`tshark -D` lists them; on VCCHomeOfficePC USBPcap1 = interface 13). This is the USB sniffer. (Not WireGuard — no VPN is involved anywhere in this workflow.)
2. **Bitfocus Companion (stable build)** + the surface module for the device's family (e.g., the Mirabox Stream Dock module for Mirabox/VSDinside decks). Companion is the *known-good host*: if it can drive the board, the board is good, and its traffic is the reference behavior we copy. Prefer Companion over vendor software — it is open source and never flashes the device.
3. **Vendor software** — download only. Install ONLY as a tiebreaker if Companion also gets silence, capture running, and decline any firmware-update offer. Never let vendor software update firmware mid-hunt.
4. **Our bench host** — the ESP32-P4 relay board (serial + TCP console) for replay tests, plus PlatformIO to build/flash it.
5. Python + a text editor for decoding extracts.

## Phase 0 — Identify the device

- Plug in, record VID/PID, serial number, and how Windows enumerates it (Device Manager / USB descriptors): interfaces, endpoint addresses and directions, max packet sizes.
- Research pass: look for existing open-source drivers (Companion surface modules, community libraries) and note their claimed packet formats, command names, and input maps — labeled UNVERIFIED until a capture confirms them.
- If the device answers any identity/version probe, record the exact firmware string.

## Phase 1 — Prove the device good with a known host

- Install Companion, add the matching surface module (Settings → Surfaces), confirm the device appears, lights up, and responds to a press.
- If the known-good host cannot drive it either, stop: the fault is the device, cable, or port — not our future driver.

## Phase 2 — Capture the connect sequence

- Start the USBPcap capture BEFORE plugging the device in (verify the file is actually growing before the operator acts).
- Plug in, let the known host fully initialize the device, wait ~15 s, stop the capture.
- Decode the host→device stream IN ORDER: the init recipe (every distinct command, in sequence), image uploads, and the keep-alive command and its cadence. Also record what does NOT happen (e.g., no control-pipe probes on the N3) — absences narrow the diff later.

## Phase 3 — Map every input

- Photograph the surface and assign physical labels first (our scheme: buttons = column number + row letter on the grid; knobs = K1, K2, ...; every label two characters). Build a labeled photo.
- Start a fresh capture. The operator performs each control ONE at a time, in a called-out order, ~2 s apart, narrating aloud: for buttons, press and release; for knobs, turn left, turn right, push.
- Decode the device→host reports: find the code byte and the state byte (press/release; rotation reports carry state 0, one report per detent on the N3). The performed order disambiguates every code. A clean run has zero unexplained reports.
- Result: a verified physical → code table for every control.

## Phase 4 — Map outputs and host settings

- Brightness: drag the host's slider slowly through its range while capturing; confirm the value byte tracks the setting and note the exact byte offset and scale.
- Rotation: cycle the host's rotation settings while capturing. If no new command appears and only the image payloads change, rotation is host-side image preparation, not a device feature.
- Photograph the physical result vs the host's screen: displays may be natively rotated (the N3 renders images 90° CCW), and the host's emulator may show placeholder labels that are never sent to the device. Trust the capture, not the UI.
- Note grid geometry: the host's logical grid may be larger than the physical keys (the N3 surface is 3×5 in Companion; the deck shows a 3×2 window set by the X/Y offsets).

## Phase 5 — Replay on our hardware

- Positive control first: prove the bench host's receive path with a known simple device (a USB keyboard) before blaming the target device for silence.
- Implement the captured init recipe verbatim on the bench host, then run the same physical actions and listen.
- If input is silent, diff our stream against the Phase 2 capture and A/B the difference ONE step at a time (on the N3, the never-yet-replayed candidates are the LBL packet and the BAT/JPEG/STP image uploads). A transfer completing at USB level is not success — only the device's behavior is.

## Phase 6 — Write the driver and the device file

Per device, save one record containing: identity (VID/PID, firmware string), endpoints, packet framing, the init recipe in order, keep-alive cadence, the verified input map (physical label → code), output commands (brightness, image upload format and size, clear/commit), display quirks (native rotation, repaint behavior), and the capture files that prove each claim. Log the session in the bench log the same day.

## Pitfalls (learned the hard way)

- Starting the capture after plug-in loses enumeration and init — always capture first, plug second.
- An operator narrating each action aloud is what makes a 100 MB capture decodable in minutes.
- Serial ports have exactly one owner; a monitor left open blocks flashing and capture tools.
- Background captures over SSH must be launched so they survive the session (WMI process create), and stopped explicitly; verify size/duration afterwards.
- "The command sent fine" ≠ "the device accepted it." Verify on the device.
- Keep the no-surprises rule: no firmware updates, no vendor installs, no untested commands (e.g., anything that might write the boot logo) until the capture evidence says they are safe.
