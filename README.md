# PTZ Deck Interrogator

Third member of the PTZ Deck family: Lite runs the cameras, Touch is the
hardware, the Interrogator makes new macro decks confess their protocols.

Send it to a person with a macro deck. It checks their PC for conflicts
(read-only), identifies the deck, listens to it while they work every
control, decodes a USB capture of a known-good host driving it, and hands
back a support package - a human-readable code doc plus a machine-readable
profile - that Lite and Touch can consume to support that deck.

Design: `INTERROGATOR-DESIGN.md`. Method: `METHODOLOGY.md`.

## v0.1.0 scope

- Preflight conflict checks (read-only, report-only).
- HID identify (VID/PID, strings, report sizes from the descriptor).
- Companion detection - an existing install is used, never replaced.
- USBPcap detection; start/stop a capture if it is already installed.
  (Installing USBPcap, with reboot-resume and teardown, is v0.2.)
- Tier 1 guided session: direct HID listen, called-out control walk,
  live decode into an input map. Works with any HID device.
- Tier 2 offline decode of USBPcap captures (pcapng or pcap): identity,
  init recipe with timing, keep-alive cadence, command histogram, key
  image reassembly, input map. Validated against the 2026-12-22 N3
  captures - the decoded input map matches the bench-verified 18-input
  map exactly.
- Support-package generation (CODE-DOC.md + profile.json + images +
  deck-filtered evidence).
- Change manifest + teardown screen (v0.1 changes nothing, and says so).

## Run from source

```
py -3.14 main.py                 # GUI
py -3.14 main.py --selftest OUTDIR --capture3 deck-usb-capture3.pcapng --capture4 deck-usb-capture4.pcapng
py -3.14 main.py --decode CAPTURE.pcapng
```

## Build the exe (on the Windows PC)

`build.ps1` creates a project venv, installs PyInstaller into it, and
builds `dist\PTZ-Deck-Interrogator.exe` (single file, windowed). The
script also measures and prints the exe's PE subsystem - it must be 2
(Windows GUI).
